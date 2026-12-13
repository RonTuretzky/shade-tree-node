// BLE protocol shared with the KSJ operator app. ShadeNet owns app_main,
// NVS initialization, both serial consoles and all IP networking.
#include "ksj_ble.h"
#include "run_guard.h"
#include "cabinet.h"
#include "esp_random.h"
#include "esp_mac.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "host/ble_hs.h"
#include "host/util/util.h"
#include "mbedtls/md.h"
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "nvs_flash.h"
#include "services/gap/ble_svc_gap.h"
#include "services/gatt/ble_svc_gatt.h"
#include <stdio.h>
#include <string.h>

// One local operator, plus one outbound connection to the selected cabinet.
static uint8_t owner_key[16];
static ksj_guard owner;
static atomic_bool online;

bool ksj_reserve_auto_restart(void) {
    return ksj_claim(&owner, KSJ_RESTART);
}
static uint16_t operator_conn = BLE_HS_CONN_HANDLE_NONE;
static int64_t idle_deadline;
static struct ble_npl_callout tick;
static struct {
    uint8_t challenge[16], frame[20];
    uint8_t client[16], command_tag[16], proof[16];
    uint32_t sequence;
    size_t length;
    int64_t expires;
    bool authenticated;
} session;

#define TIMER_UUID(id) BLE_UUID128_INIT(0x57,0x31,0xc2,0xd7,0xe7,0x55,0x51,0x9b, \
                                       0x15,0x4e,0x55,0xc0,id,0x91,0x49,0xbb)
static const ble_uuid128_t uuid[] = {
    TIMER_UUID(0), TIMER_UUID(1), TIMER_UUID(2), TIMER_UUID(3), TIMER_UUID(4), TIMER_UUID(5)
};

// Bind every status to this browser session and its last committed request.
// At 56 bytes this input cannot be confused with a command (17 to 36 bytes).
static bool sign_status(const uint8_t data[20]) {
    uint8_t input[56], mac[32];
    memcpy(input, session.client, 16);
    memcpy(input + 16, session.command_tag, 16);
    ++session.sequence;
    for (int i = 0; i < 4; ++i) input[32+i] = session.sequence >> (8*i);
    memcpy(input + 36, data, 20);
    if (mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), owner_key,
                        sizeof owner_key, input, sizeof input, mac)) return false;
    memcpy(session.proof, mac, 16);
    return true;
}

static bool verify(const uint8_t tag[16]) {
    uint8_t input[36], mac[32];
    memcpy(input, session.challenge, 16);
    memcpy(input + 16, session.frame, session.length);
    if (mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), owner_key,
                        sizeof owner_key, input, 16 + session.length, mac)) return false;
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < 16; ++i) diff |= mac[i] ^ tag[i];
    return diff == 0;
}

static int access_timer(uint16_t conn, uint16_t attr, struct ble_gatt_access_ctxt *ctxt, void *arg) {
    if (conn != operator_conn) return BLE_ATT_ERR_INSUFFICIENT_AUTHOR;
    const int64_t now = esp_timer_get_time();
    uint8_t data[20];
    size_t len = OS_MBUF_PKTLEN(ctxt->om);
    switch ((uintptr_t)arg) {
    case 1:
        esp_fill_random(session.challenge, 16);
        session.expires = now + 10000000;
        session.length = 0;
        return os_mbuf_append(ctxt->om, session.challenge, 16) ? BLE_ATT_ERR_INSUFFICIENT_RES : 0;
    case 2:
        if (!len || len > sizeof session.frame || now >= session.expires ||
            os_mbuf_copydata(ctxt->om, 0, len, session.frame))
            return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
        session.length = len;
        return 0;
    case 3: {
        bool valid = len == 16 && session.length && now < session.expires &&
            !os_mbuf_copydata(ctxt->om, 0, len, data) && verify(data);
        session.expires = 0; // Consume the challenge on every attempt, including failure.
        if (!valid || (!session.authenticated && session.frame[0] != 1))
            return BLE_ATT_ERR_INSUFFICIENT_AUTHOR;
        bool arming = session.frame[0] == 3;
        if (arming && !ksj_claim(&owner, KSJ_RUN)) return BLE_ATT_ERR_UNLIKELY;
        if (!cabinet_command(session.frame, session.length)) {
            if (arming) ksj_release_run(&owner);
            return BLE_ATT_ERR_UNLIKELY;
        }
        if (!cabinet_busy()) ksj_release_run(&owner);
        if (session.frame[0] == 1) {
            memcpy(session.client, session.frame + 1, 16);
            session.sequence = 0;
        }
        memcpy(session.command_tag, data, 16);
        session.authenticated = true;
        idle_deadline = now + 30000000;
        return 0;
    }
    case 4:
        if (!session.authenticated) return BLE_ATT_ERR_INSUFFICIENT_AUTHOR;
        idle_deadline = now + 30000000;
        cabinet_status(data);
        if (!sign_status(data)) return BLE_ATT_ERR_UNLIKELY;
        return os_mbuf_append(ctxt->om, data, sizeof data) ? BLE_ATT_ERR_INSUFFICIENT_RES : 0;
    case 5:
        if (!session.authenticated || !session.sequence) return BLE_ATT_ERR_INSUFFICIENT_AUTHOR;
        return os_mbuf_append(ctxt->om, session.proof, 16) ? BLE_ATT_ERR_INSUFFICIENT_RES : 0;
    default: return BLE_ATT_ERR_UNLIKELY;
    }
}

#define CHARACTERISTIC(id, mode) { .uuid = &uuid[id].u, .flags = mode, \
                                    .access_cb = access_timer, .arg = (void *)(id) }
static const struct ble_gatt_svc_def services[] = {
    { .type = BLE_GATT_SVC_TYPE_PRIMARY, .uuid = &uuid[0].u,
      .characteristics = (struct ble_gatt_chr_def[]) {
          CHARACTERISTIC(1, BLE_GATT_CHR_F_READ),
          CHARACTERISTIC(2, BLE_GATT_CHR_F_WRITE),
          CHARACTERISTIC(3, BLE_GATT_CHR_F_WRITE),
          CHARACTERISTIC(4, BLE_GATT_CHR_F_READ),
          CHARACTERISTIC(5, BLE_GATT_CHR_F_READ),
          {0}
      } },
    {0}
};

static int operator_event(struct ble_gap_event *event, void *arg) {
    if (event->type == BLE_GAP_EVENT_CONNECT && event->connect.status == 0) {
        operator_conn = event->connect.conn_handle;
        session = (typeof(session)){0};
        idle_deadline = esp_timer_get_time() + 20000000;
    } else if (event->type == BLE_GAP_EVENT_DISCONNECT) {
        operator_conn = BLE_HS_CONN_HANDLE_NONE;
        session.authenticated = false;
        // Closing the operator app has no effect on an accepted countdown.
    }
    return 0;
}

static void advertise(void) {
    uint8_t own;
    if (operator_conn != BLE_HS_CONN_HANDLE_NONE || ble_gap_adv_active() ||
        ble_hs_id_infer_auto(0, &own)) return;
    struct ble_hs_adv_fields fields = {
        .flags = BLE_HS_ADV_F_DISC_GEN | BLE_HS_ADV_F_BREDR_UNSUP,
        .name = (uint8_t *)ble_svc_gap_device_name(),
        .name_len = strlen(ble_svc_gap_device_name()),
        .name_is_complete = 1
    };
    struct ble_gap_adv_params params = {
        .conn_mode = BLE_GAP_CONN_MODE_UND, .disc_mode = BLE_GAP_DISC_MODE_GEN
    };
    if (!ble_gap_adv_set_fields(&fields))
        ble_gap_adv_start(own, NULL, BLE_HS_FOREVER, &params, operator_event, NULL);
}

static void on_tick(struct ble_npl_event *event) {
    if (ble_hs_synced()) {
        cabinet_tick();
        if (!cabinet_busy()) ksj_release_run(&owner);
        if (operator_conn != BLE_HS_CONN_HANDLE_NONE && esp_timer_get_time() >= idle_deadline)
            ble_gap_terminate(operator_conn, BLE_ERR_REM_USER_CONN_TERM);
        advertise();
    }
    ble_npl_callout_reset(&tick, ble_npl_time_ms_to_ticks32(100));
}

static void on_reset(int reason) {
    operator_conn = BLE_HS_CONN_HANDLE_NONE;
    atomic_store(&online, false);
    cabinet_reset();
    ksj_release_run(&owner);
}

static void on_sync(void) {
    if (ble_hs_util_ensure_addr(0)) {
        printf("KSJ state=unavailable reason=ble_address\n");
        return;
    }
    atomic_store(&online, true);
    printf("KSJ state=ready name=\"%s\" console=KEY\n", ble_svc_gap_device_name());
    ble_npl_callout_reset(&tick, ble_npl_time_ms_to_ticks32(100));
}

static void host_task(void *arg) {
    nimble_port_run();
    nimble_port_freertos_deinit();
}

bool ksj_show_key(void) {
    if (!atomic_load(&online)) return false;
    // Only an explicit KEY command on the existing local serial console.
    char text[33] = {0};
    for (int i = 0; i < 16; ++i) snprintf(text + 2*i, 3, "%02x", owner_key[i]);
    printf("Owner key: %s\n", text);
    return true;
}

static esp_err_t load_owner(nvs_handle_t storage) {
    size_t len = sizeof owner_key;
    esp_err_t err = nvs_get_blob(storage, "owner", owner_key, &len);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        len = sizeof owner_key;
        esp_fill_random(owner_key, len);
        err = nvs_set_blob(storage, "owner", owner_key, sizeof owner_key);
        if (err == ESP_OK) err = nvs_commit(storage);
    }
    if (err != ESP_OK) return err;
    if (len != sizeof owner_key) return ESP_ERR_INVALID_SIZE;
    return cabinet_init(storage);
}

esp_err_t ksj_start(void) {
    nvs_handle_t storage;
    esp_err_t err = nvs_open("ksj_timer", NVS_READWRITE, &storage);
    if (err != ESP_OK) return err;
    err = nimble_port_init();
    if (err != ESP_OK) {
        nvs_close(storage);
        return err;
    }
    // The controller is up, so the chip's RNG has radio entropy.
    err = load_owner(storage);
    uint8_t mac[6];
    if (err == ESP_OK) err = esp_read_mac(mac, ESP_MAC_BT);
    if (err != ESP_OK) goto failed;
    ble_hs_cfg.sync_cb = on_sync;
    ble_hs_cfg.reset_cb = on_reset;
    ble_svc_gap_init();
    ble_svc_gatt_init();
    char name[24];
    snprintf(name, sizeof name, "Vend Timer %02X%02X", mac[4], mac[5]);
    if (ble_svc_gap_device_name_set(name) || ble_gatts_count_cfg(services) ||
        ble_gatts_add_svcs(services)) {
        err = ESP_FAIL;
        goto failed;
    }
    ble_npl_callout_init(&tick, nimble_port_get_dflt_eventq(), on_tick, NULL);
    nimble_port_freertos_init(host_task);
    return ESP_OK;
failed:
    nvs_close(storage);
    nimble_port_deinit();
    return err;
}
