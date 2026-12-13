/* Slot 0: the onboard SIM7670G of the LILYGO T-SIM7670G-S3 (H707), PPP over UART1.
 *
 * Bring-up as in the bench (esp32-dualcell/main/uart_modem.c): LILYGO's pins (ESP TX 11, RX 10,
 * DTR 9, active-low RESET 17, PWRKEY 18), reset deasserted without resetting a running modem,
 * PWRKEY pulsed (100 ms) only after AT sync failed, generic 3GPP AT/PPP, no SIM PIN entry.
 * Added: everything runs on the slot's own task, failures are retried with back-off instead of
 * aborting, and a link that stays down for LINK_GRACE_MS is dialled again (PPP over UART does
 * not redial by itself). */
#include "cell_private.h"

#include "driver/gpio.h"
#include "esp_modem_api.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#define PIN_DTR 9
#define PIN_RX 10
#define PIN_TX 11
#define PIN_RESET 17
#define PIN_PWRKEY 18

#define POLL_MS 2000
/* A dialled link with no address for this long is dialled again. */
#define LINK_GRACE_MS 90000
#define BACKOFF_MIN_MS 10000
#define BACKOFF_MAX_MS 300000
#define BLOCKED_RECHECK_MS 60000

static esp_modem_dce_t *dce;

static void power_pulse(void)
{
    ESP_LOGI(SN_TAG, "slot=uart state=pwrkey_pulse");
    gpio_set_level(PIN_PWRKEY, 1);
    vTaskDelay(pdMS_TO_TICKS(100));
    gpio_set_level(PIN_PWRKEY, 0);
    vTaskDelay(pdMS_TO_TICKS(10000));
}

/* AT sync, pulsing PWRKEY once if the modem does not answer (it is probably off). */
static esp_err_t sync_modem(void)
{
    for (int i = 0; i < 3; i++) {
        if (esp_modem_sync(dce) == ESP_OK) return ESP_OK;
        vTaskDelay(pdMS_TO_TICKS(500));
    }
    power_pulse();
    return esp_modem_sync(dce);
}

/* Command mode -> data mode. ESP_ERR_INVALID_STATE: SIM not ready (never a PIN guess). */
static esp_err_t dial(void)
{
    esp_err_t err = sync_modem();
    if (err != ESP_OK) return ESP_ERR_TIMEOUT;
    esp_modem_set_echo(dce, false);
    bool pin_ready = false;
    if (esp_modem_read_pin(dce, &pin_ready) != ESP_OK || !pin_ready) return ESP_ERR_INVALID_STATE;
    return esp_modem_set_mode(dce, ESP_MODEM_MODE_DATA);
}

static esp_err_t create(sn_slot_t *slot)
{
    gpio_config_t pins = {
        .pin_bit_mask = (1ULL << PIN_DTR) | (1ULL << PIN_RESET) | (1ULL << PIN_PWRKEY),
        .mode = GPIO_MODE_OUTPUT,
    };
    esp_err_t err = gpio_config(&pins);
    if (err != ESP_OK) return err;
    gpio_set_level(PIN_RESET, 1); /* deassert reset; do not reset an already running modem */
    gpio_set_level(PIN_DTR, 0);   /* awake */
    gpio_set_level(PIN_PWRKEY, 0);

    esp_netif_inherent_config_t base = ESP_NETIF_INHERENT_DEFAULT_PPP();
    base.if_key = "CELL_UART";
    base.if_desc = "lane0-onboard-cellular";
    base.route_prio = 20;
    esp_netif_config_t config = {.base = &base, .stack = ESP_NETIF_NETSTACK_DEFAULT_PPP};
    esp_netif_t *netif = esp_netif_new(&config);
    if (!netif) return ESP_ERR_NO_MEM;

    esp_modem_dte_config_t dte = ESP_MODEM_DTE_DEFAULT_CONFIG();
    dte.uart_config.port_num = UART_NUM_1;
    dte.uart_config.tx_io_num = PIN_TX;
    dte.uart_config.rx_io_num = PIN_RX;
    dte.uart_config.rts_io_num = -1;
    dte.uart_config.cts_io_num = -1;
    dte.uart_config.baud_rate = 115200;
    dte.uart_config.flow_control = ESP_MODEM_FLOW_CONTROL_NONE;
    /* The APN pointer must outlive the DCE: it points into the slot's own buffer. */
    esp_modem_dce_config_t dc = ESP_MODEM_DCE_DEFAULT_CONFIG(slot->apn);
    /* Generic 3GPP AT/PPP, not a claim of validated SIM7670G support. */
    dce = esp_modem_new_dev(ESP_MODEM_DCE_GENERIC, &dte, &dc, netif);
    if (!dce) {
        esp_netif_destroy(netif);
        return ESP_FAIL;
    }
    __atomic_store_n(&slot->netif, netif, __ATOMIC_RELEASE);
    return ESP_OK;
}

static void uart_task(void *arg)
{
    sn_slot_t *slot = &sn_slots[SN_CELL_SLOT_UART];
    int backoff = BACKOFF_MIN_MS;
    while (create(slot) != ESP_OK) {
        sn_set_state(SN_CELL_SLOT_UART, SN_CELL_FAILED);
        ESP_LOGE(SN_TAG, "slot=uart state=create_failed retry_ms=%d", backoff);
        vTaskDelay(pdMS_TO_TICKS(backoff));
        backoff = backoff * 2 > BACKOFF_MAX_MS ? BACKOFF_MAX_MS : backoff * 2;
    }
    backoff = BACKOFF_MIN_MS;
    bool in_data = false;
    int64_t down_ms = 0;
    for (;;) {
        if (!in_data) {
            sn_set_state(SN_CELL_SLOT_UART, SN_CELL_STARTING);
            esp_err_t err = dial();
            if (err == ESP_OK) {
                ESP_LOGI(SN_TAG, "slot=uart state=data_mode");
                sn_set_state(SN_CELL_SLOT_UART, SN_CELL_DATA);
                in_data = true;
                down_ms = 0;
                backoff = BACKOFF_MIN_MS;
            } else if (err == ESP_ERR_INVALID_STATE) {
                /* Absent SIM or one that wants a PIN: nothing to do here but look again. */
                ESP_LOGE(SN_TAG, "slot=uart state=blocked reason=sim_not_ready pin_entry=unsupported");
                sn_set_state(SN_CELL_SLOT_UART, SN_CELL_BLOCKED);
                vTaskDelay(pdMS_TO_TICKS(BLOCKED_RECHECK_MS));
            } else {
                ESP_LOGW(SN_TAG, "slot=uart state=dial_failed err=%s retry_ms=%d", esp_err_to_name(err), backoff);
                sn_set_state(SN_CELL_SLOT_UART, SN_CELL_FAILED);
                vTaskDelay(pdMS_TO_TICKS(backoff));
                backoff = backoff * 2 > BACKOFF_MAX_MS ? BACKOFF_MAX_MS : backoff * 2;
            }
            continue;
        }
        vTaskDelay(pdMS_TO_TICKS(POLL_MS));
        if (sn_cell_link_up(SN_CELL_SLOT_UART)) {
            down_ms = 0;
            continue;
        }
        down_ms += POLL_MS;
        if (down_ms < LINK_GRACE_MS) continue;
        /* Leave data mode (ignored if the modem already dropped to command mode), dial again. */
        ESP_LOGW(SN_TAG, "slot=uart state=redial down_ms=%lld", (long long)down_ms);
        sn_set_state(SN_CELL_SLOT_UART, SN_CELL_REDIAL);
        __atomic_add_fetch(&slot->redials, 1, __ATOMIC_RELAXED);
        esp_modem_set_mode(dce, ESP_MODEM_MODE_COMMAND);
        in_data = false;
    }
}

esp_err_t sn_cell_start_uart(const char *apn)
{
    sn_slot_t *slot = &sn_slots[SN_CELL_SLOT_UART];
    if (sn_cell_state(SN_CELL_SLOT_UART) != SN_CELL_OFF) return ESP_ERR_INVALID_STATE;
    if (!sn_valid_apn(apn)) return ESP_ERR_INVALID_ARG;
    esp_err_t err = sn_common_init();
    if (err != ESP_OK) return err;
    strlcpy(slot->apn, apn, sizeof(slot->apn));
    sn_set_state(SN_CELL_SLOT_UART, SN_CELL_STARTING);
    if (xTaskCreate(uart_task, "cell_uart", 4096, NULL, 5, NULL) != pdPASS) {
        sn_set_state(SN_CELL_SLOT_UART, SN_CELL_OFF);
        return ESP_ERR_NO_MEM;
    }
    return ESP_OK;
}
