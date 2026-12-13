#include "cabinet.h"
#include "wire.h"
#include "host/ble_hs.h"
#include "esp_timer.h"
#include "esp_random.h"
#include <string.h>

// All callbacks and the tick run on the NimBLE host queue. Each outgoing link
// gets a distinct token so late events cannot act on a subsequent job.
static timer_job job;
static nvs_handle_t store;
static ble_addr_t bound, peer;
static bool paired, found, ambiguous;
static char expected_name[19];
static uint16_t link = BLE_HS_CONN_HANDLE_NONE;
static uintptr_t generation;
static struct {
    uint16_t start, end, tx, rx, rx_end, cccd;
} handles;

static int64_t now(void) { return esp_timer_get_time() / 1000; }
static void *token(void) { return (void *)generation; }
static int gap_event(struct ble_gap_event *event, void *arg);
static void dispatch(enum action action);

static void disconnect_peer(void) {
    ++generation;
    if (ble_gap_disc_active()) ble_gap_disc_cancel();
    if (ble_gap_conn_active()) ble_gap_conn_cancel();
    if (link != BLE_HS_CONN_HANDLE_NONE) {
        ble_gap_terminate(link, BLE_ERR_REM_USER_CONN_TERM);
        link = BLE_HS_CONN_HANDLE_NONE;
    }
}

static void fail(enum failure reason) {
    dispatch(timer_fail(&job, reason));
}

static void send_command(enum response wait_for, const uint8_t *bytes, size_t len) {
    timer_wait(&job, wait_for, now());
    if (ble_gattc_write_no_rsp_flat(link, handles.tx, bytes, len)) fail(LINK_LOST);
}

static void dispatch(enum action action) {
    uint8_t own;
    switch (action) {
    case NONE: return;
    case CONNECT:
        ++generation;
        memset(&handles, 0, sizeof handles);
        if (ble_hs_id_infer_auto(0, &own) ||
            ble_gap_connect(own, &peer, 10000, NULL, gap_event, token())) fail(LINK_LOST);
        break;
    case QUERY:
        send_command(STATES, read_doors, sizeof read_doors);
        break;
    case OPEN: {
        uint8_t bit = job.attempted & ~job.opened;
        if (job.phase != RELEASING || !bit || bit > 8 || (bit & (bit - 1))) {
            fail(NOT_CLOSED);
            break;
        }
        const int index = __builtin_ctz((unsigned)bit);
        send_command(OPEN_REPORT, open_door[index], sizeof open_door[index]);
        break;
    }
    case FINISH:
        disconnect_peer();
        if (job.selected) {
            // A reset during a run leaves this marker set and never replays it.
            if (nvs_set_u8(store, "in_progress", 0) != ESP_OK ||
                nvs_commit(store) != ESP_OK) timer_fail(&job, STORAGE_ERROR);
        }
        break;
    }
}

static int subscribed(uint16_t conn, const struct ble_gatt_error *err,
                      struct ble_gatt_attr *attr, void *arg) {
    if (arg != token() || conn != link) return 0;
    if (err->status) fail(PROFILE_ERROR);
    else send_command(ACK, handshake, sizeof handshake);
    return 0;
}

static int descriptor(uint16_t conn, const struct ble_gatt_error *err,
                      uint16_t value, const struct ble_gatt_dsc *dsc, void *arg) {
    if (arg != token() || conn != link) return 0;
    if (!err->status) {
        if (ble_uuid_u16(&dsc->uuid.u) == 0x2902) handles.cccd = dsc->handle;
    } else {
        const uint8_t enable[] = {1, 0};
        if (err->status != BLE_HS_EDONE || !handles.cccd ||
            ble_gattc_write_flat(conn, handles.cccd, enable, 2, subscribed, arg))
            fail(PROFILE_ERROR);
    }
    return 0;
}

static int characteristic(uint16_t conn, const struct ble_gatt_error *err,
                          const struct ble_gatt_chr *chr, void *arg) {
    if (arg != token() || conn != link) return 0;
    if (!err->status) {
        if (handles.rx && !handles.rx_end) handles.rx_end = chr->def_handle - 1;
        uint16_t uuid = ble_uuid_u16(&chr->uuid.u);
        if (uuid == KSJ_WRITE && (chr->properties & BLE_GATT_CHR_PROP_WRITE_NO_RSP))
            handles.tx = chr->val_handle;
        if (uuid == KSJ_NOTIFY && (chr->properties & BLE_GATT_CHR_PROP_NOTIFY))
            handles.rx = chr->val_handle;
    } else {
        if (!handles.rx_end) handles.rx_end = handles.end;
        if (err->status != BLE_HS_EDONE || !handles.tx || !handles.rx ||
            handles.rx_end <= handles.rx ||
            ble_gattc_disc_all_dscs(conn, handles.rx, handles.rx_end, descriptor, arg))
            fail(PROFILE_ERROR);
    }
    return 0;
}

static int service(uint16_t conn, const struct ble_gatt_error *err,
                   const struct ble_gatt_svc *svc, void *arg) {
    if (arg != token() || conn != link) return 0;
    if (!err->status) {
        handles.start = svc->start_handle;
        handles.end = svc->end_handle;
    } else if (err->status != BLE_HS_EDONE || !handles.start ||
               ble_gattc_disc_all_chrs(conn, handles.start, handles.end, characteristic, arg)) {
        fail(PROFILE_ERROR);
    }
    return 0;
}

static void match_target(const struct ble_gap_disc_desc *adv) {
    struct ble_hs_adv_fields fields;
    if (ble_hs_adv_parse_fields(&fields, adv->data, adv->length_data) ||
        !fields.name_is_complete || fields.name_len != strlen(expected_name) ||
        memcmp(fields.name, expected_name, fields.name_len)) return;
    if (found && ble_addr_cmp(&peer, &adv->addr)) ambiguous = true;
    peer = adv->addr;
    found = true;
}

static int gap_event(struct ble_gap_event *event, void *arg) {
    if (arg != token()) {
        if (event->type == BLE_GAP_EVENT_CONNECT && !event->connect.status)
            ble_gap_terminate(event->connect.conn_handle, BLE_ERR_REM_USER_CONN_TERM);
        return 0;
    }
    switch (event->type) {
    case BLE_GAP_EVENT_DISC:
        match_target(&event->disc);
        break;
    case BLE_GAP_EVENT_DISC_COMPLETE:
        if (!found) fail(NO_TARGET);
        else if (ambiguous) fail(MULTIPLE_TARGETS);
        else if (paired && ble_addr_cmp(&bound, &peer)) fail(WRONG_TARGET);
        else {
            memcpy(job.target, peer.val, 6);
            dispatch(CONNECT);
        }
        break;
    case BLE_GAP_EVENT_CONNECT:
        if (event->connect.status) {
            fail(LINK_LOST);
            break;
        }
        link = event->connect.conn_handle;
        if (ble_gattc_disc_svc_by_uuid(link, BLE_UUID16_DECLARE(KSJ_SERVICE), service, arg))
            fail(PROFILE_ERROR);
        break;
    case BLE_GAP_EVENT_DISCONNECT:
        link = BLE_HS_CONN_HANDLE_NONE;
        fail(LINK_LOST);
        break;
    case BLE_GAP_EVENT_NOTIFY_RX: {
        if (event->notify_rx.conn_handle != link ||
            event->notify_rx.attr_handle != handles.rx) break;
        struct os_mbuf *data = event->notify_rx.om;
        for (int i = 0; i < OS_MBUF_PKTLEN(data); ++i) {
            uint8_t byte;
            if (os_mbuf_copydata(data, i, 1, &byte)) break;
            enum action action = timer_receive(&job, byte, now());
            // Bytes already in this notification cannot acknowledge the next write.
            if (action != NONE) {
                dispatch(action);
                break;
            }
        }
        break;
    }
    }
    return 0;
}

bool cabinet_busy(void) { return job.phase == ARMED || job.phase == RELEASING; }

esp_err_t cabinet_init(nvs_handle_t storage) {
    store = storage;
    size_t len = sizeof bound;
    esp_err_t result = nvs_get_blob(store, "cabinet", &bound, &len);
    if (result != ESP_ERR_NVS_NOT_FOUND) {
        if (result != ESP_OK) return result;
        if (len != sizeof bound) return ESP_ERR_INVALID_SIZE;
        paired = true;
    }
    uint8_t pending = 0;
    result = nvs_get_u8(store, "in_progress", &pending);
    if (result != ESP_ERR_NVS_NOT_FOUND && result != ESP_OK) return result;
    if (pending) timer_fail(&job, RESTARTED);
    return ESP_OK;
}

void cabinet_reset(void) {
    ++generation;
    link = BLE_HS_CONN_HANDLE_NONE;
    if (timer_active(&job) || job.phase == READY) timer_fail(&job, LINK_LOST);
}

void cabinet_tick(void) { dispatch(timer_tick(&job, now())); }

bool cabinet_command(const uint8_t *data, size_t length) {
    if (!length) return false;
    switch (data[0]) {
    case 1: return length == 17; // Authenticate and read the current job.
    case 2: {
        if (length < 3 || length > 20 || data[1] > 1 ||
            memchr(data + 2, 0, length - 2) ||
            !timer_check(&job, esp_random(), data[1], now())) return false;
        memcpy(expected_name, data + 2, length - 2);
        expected_name[length - 2] = 0;
        found = ambiguous = false;
        ++generation;
        uint8_t own;
        struct ble_gap_disc_params filter = { .passive = 0, .filter_duplicates = 0 };
        if (ble_hs_id_infer_auto(0, &own) || ble_gap_disc(own, 4000, &filter, gap_event, token()))
            fail(LINK_LOST);
        return true;
    }
    case 3: {
        if (length != 16 || !timer_arm(&job, read_u32(data + 1), data[5],
                                       read_u32(data + 6), data + 10, now())) return false;
        if ((!paired && nvs_set_blob(store, "cabinet", &peer, sizeof peer) != ESP_OK) ||
            nvs_set_u8(store, "in_progress", 1) != ESP_OK || nvs_commit(store) != ESP_OK) {
            fail(STORAGE_ERROR);
            return false;
        }
        bound = peer;
        paired = true;
        return true;
    }
    case 4:
        if (length != 5 || timer_cancel(&job, read_u32(data + 1)) != FINISH) return false;
        dispatch(FINISH);
        return true;
    default: return false;
    }
}

void cabinet_status(uint8_t out[20]) { timer_status(&job, out, now()); }
