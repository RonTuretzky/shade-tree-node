/* Slot 1: one external USB PPP modem on the ESP32-S3's native USB port (host mode).
 *
 * As in the bench (esp32-dualcell/main/usb_modem.c), through iot_usbh_modem 2.2.0, matched by
 * the VID/PID and PPP interface number read from the device's own descriptors; the optional
 * separate AT interface is not used. Here the ids come from NVS at run time instead of Kconfig,
 * so one image fits any dongle.
 *
 * The driver's daemon (auto-connect, left on) dials when the device attaches and tears PPP
 * down when it detaches. Upstream it never dials again while the device stays attached, and
 * its STAGE_ERROR is left only by a detach. usbh_modem.c is patched at build time
 * (tools/patch_usbh_modem.py, see MULTICELL.md for the stage traces) with
 * shadenet_usbh_modem_redial(), which this supervisor calls when the link has been down for
 * LINK_GRACE_MS:
 *   ESP_OK                 queued: PPP stopped, modem back to command mode, dialled again;
 *   ESP_ERR_NOT_FOUND      no device attached: nothing to do, the daemon dials on attach;
 *   ESP_ERR_INVALID_STATE  the daemon is busy (syncing, dialling): looked at again later.
 * The call returns at once, so this task never blocks on the driver. */
#include "cell_private.h"

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "iot_usbh_cdc.h"
#include "iot_usbh_modem.h"

#define POLL_MS 2000
/* Down this long (device attached or not) before the supervisor acts, and again between two
 * redials: a dial attempt takes up to ~40 s (SIM, signal and registration checks retry 5 x 2 s
 * each), so this leaves it time to finish. */
#define LINK_GRACE_MS 180000

/* Added to usbh_modem.c by tools/patch_usbh_modem.py; not in the driver's header. */
esp_err_t shadenet_usbh_modem_redial(void);

/* The driver keeps a pointer to this list: it must stay valid for as long as it is installed. */
static usb_modem_id_t ids[2];

static void usb_task(void *arg)
{
    sn_slot_t *slot = &sn_slots[SN_CELL_SLOT_USB];
    int64_t down_ms = 0;
    bool was_up = false;
    esp_err_t last = ESP_OK;
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(POLL_MS));
        if (sn_cell_link_up(SN_CELL_SLOT_USB)) {
            if (!was_up) ESP_LOGI(SN_TAG, "slot=usb state=link_up");
            was_up = true;
            down_ms = 0;
            last = ESP_OK;
            sn_set_state(SN_CELL_SLOT_USB, SN_CELL_DATA);
            continue;
        }
        if (was_up) {
            ESP_LOGW(SN_TAG, "slot=usb state=link_down");
            sn_set_state(SN_CELL_SLOT_USB, SN_CELL_STARTING);
        }
        was_up = false;
        down_ms += POLL_MS;
        if (down_ms < LINK_GRACE_MS) continue;
        down_ms = 0;
        esp_err_t err = shadenet_usbh_modem_redial();
        if (err == ESP_OK) {
            ESP_LOGW(SN_TAG, "slot=usb state=redial");
            __atomic_add_fetch(&slot->redials, 1, __ATOMIC_RELAXED);
            sn_set_state(SN_CELL_SLOT_USB, SN_CELL_REDIAL);
        } else if (err != last) {
            /* Said once per change, not every LINK_GRACE_MS. */
            if (err == ESP_ERR_NOT_FOUND) {
                ESP_LOGW(SN_TAG, "slot=usb state=no_device (dials when the modem attaches)");
            } else {
                ESP_LOGW(SN_TAG, "slot=usb state=redial_deferred err=%s", esp_err_to_name(err));
            }
            sn_set_state(SN_CELL_SLOT_USB, SN_CELL_STARTING);
        }
        last = err;
    }
}

esp_err_t sn_cell_start_usb(const char *apn, uint16_t vid, uint16_t pid, int ppp_itf)
{
    sn_slot_t *slot = &sn_slots[SN_CELL_SLOT_USB];
    if (sn_cell_state(SN_CELL_SLOT_USB) != SN_CELL_OFF) return ESP_ERR_INVALID_STATE;
    if (!sn_valid_apn(apn) || vid == 0 || pid == 0 || ppp_itf < 0 || ppp_itf > 255) return ESP_ERR_INVALID_ARG;
    esp_err_t err = sn_common_init();
    if (err != ESP_OK) return err;
    strlcpy(slot->apn, apn, sizeof(slot->apn));
    sn_set_state(SN_CELL_SLOT_USB, SN_CELL_STARTING);

    memset(ids, 0, sizeof(ids));
    ids[0].match_id.match_flags = USB_DEVICE_ID_MATCH_VID_PID;
    ids[0].match_id.idVendor = vid;
    ids[0].match_id.idProduct = pid;
    ids[0].modem_itf_num = ppp_itf;
    ids[0].at_itf_num = -1;
    ids[0].name = "operator-verified USB PPP modem";

    usbh_cdc_driver_config_t cdc = {
        .task_stack_size = 4096,
        .task_priority = 5,
        .task_coreid = 0,
        .skip_init_usb_host_driver = false,
    };
    err = usbh_cdc_driver_install(&cdc);
    if (err != ESP_OK) goto fail;
    usbh_modem_config_t modem = {
        .modem_id_list = ids,
        .at_tx_buffer_size = 512,
        .at_rx_buffer_size = 512,
        /* The driver copies the strings. */
        .pdp = {.enable = true, .cid = 1, .type = "IP", .apn = slot->apn},
    };
    err = usbh_modem_install(&modem);
    if (err != ESP_OK) goto fail;
    esp_netif_t *netif = usbh_modem_get_netif();
    if (!netif) {
        err = ESP_FAIL;
        goto fail;
    }
    __atomic_store_n(&slot->netif, netif, __ATOMIC_RELEASE);
    if (xTaskCreate(usb_task, "cell_usb", 3072, NULL, 4, NULL) != pdPASS) {
        /* The driver runs on; only the re-dial supervisor is missing. Say so, do not fail. */
        ESP_LOGE(SN_TAG, "slot=usb state=supervisor_not_started");
    }
    return ESP_OK;
fail:
    ESP_LOGE(SN_TAG, "slot=usb state=install_failed err=%s", esp_err_to_name(err));
    sn_set_state(SN_CELL_SLOT_USB, SN_CELL_FAILED);
    return err;
}
