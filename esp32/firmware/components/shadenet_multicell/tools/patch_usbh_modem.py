"""Generate a guarded copy of iot_usbh_modem 2.2.0's src/usbh_modem.c with two fixes. Never
edit the downloaded component or the SDK.

1. usbh_modem_ppp_stop() waited for MODEM_IDLE_BIT with clear-on-exit and no timeout. The
   daemon sets that bit once per handled stage and then blocks, so a following
   usbh_modem_ppp_start() always timed out (it waits for the bit stop had just cleared), and
   a stop whose stage ended in STAGE_ERROR (hang-up failed) or STAGE_DTE_LOSS (device gone)
   waited forever. Now stop leaves the bit set and gives up after STOP_WAIT_MS.

2. A new call, shadenet_usbh_modem_redial(), and a new stage, STAGE_REDIAL, so the supervisor
   (usb_modem.c) can dial again with the device attached: after a PPP link that died (LCP
   echo) while the driver still says RUNNING, and out of STAGE_ERROR, which upstream leaves
   only on detach/attach. STAGE_REDIAL stops the PPP netif, gets the modem back to command
   mode whatever the driver believed (AT; failing that the "+++" escape and AT again; then ATH,
   which also clears the DTE's ppp_connected flag that dial-up refuses to run with), and goes
   on to STAGE_START_PPP. Device gone: STAGE_STOP_PPP's own not-connected path (DTE_LOSS).
   Anything that fails: STAGE_ERROR, from which the supervisor tries again later.

Detach/attach is unchanged: the callbacks and auto-connect path are not touched.
"""
import hashlib
import sys
from pathlib import Path

EXPECTED_SHA = "8868af019c5f1ab280b6ec2d9cf3ded867e49ac93bb2d3dc473208ec238ac051"


def replace_once(source, old, new):
    if source.count(old) != 1:
        raise ValueError(f"usbh_modem.c: expected one occurrence of {old[:60]!r}")
    return source.replace(old, new, 1)


def patch(source):
    if hashlib.sha256(source.encode()).hexdigest() != EXPECTED_SHA:
        raise ValueError("usbh_modem.c changed; review the shadenet redial/stop patch before building")

    source = replace_once(source, """    STAGE_ERROR,      /* error stage */
} modem_stage_t;""", """    STAGE_ERROR,      /* error stage */
    STAGE_REDIAL,     /* shadenet patch: back to command mode, then dial again */
} modem_stage_t;""")

    source = replace_once(source, """    MODEM_STAGE_CODE2STR(STAGE_ERROR),
#undef MODEM_STAGE_CODE2STR""", """    MODEM_STAGE_CODE2STR(STAGE_ERROR),
    MODEM_STAGE_CODE2STR(STAGE_REDIAL),
#undef MODEM_STAGE_CODE2STR""")

    source = replace_once(source, """static void _modem_daemon_task(void *param)
{""", """/* shadenet patch: the modem back in command mode with no call, whatever this driver's flags
 * say (data mode after a dial whose PPP never started, a hang-up that failed, a modem that
 * left data mode by itself). */
static esp_err_t shadenet_back_to_command(iot_eth_driver_t *dte_drv)
{
    at_handle_t at = esp_modem_dte_get_atparser(dte_drv);
    if (esp_modem_dte_ppp_is_connect(dte_drv)) {
        /* Port to command mode (AT replies go to the parser); no AT sent here. */
        esp_modem_dte_change_port_mode(dte_drv, ESP_MODEM_COMMAND_MODE, false);
    }
    if (!DTE_RETRY_OPERATION(at_cmd_at(at) == ESP_OK, !esp_modem_dte_is_connected(dte_drv))) {
        vTaskDelay(pdMS_TO_TICKS(CONFIG_MODEM_EXIT_PPP_GAP_TIME_MS));
        at_cmd_exit_data_mode(at);
        vTaskDelay(pdMS_TO_TICKS(CONFIG_MODEM_EXIT_PPP_GAP_TIME_MS));
        ESP_RETURN_ON_FALSE(DTE_RETRY_OPERATION(at_cmd_at(at) == ESP_OK, !esp_modem_dte_is_connected(dte_drv)),
                            ESP_FAIL, TAG, "modem does not answer AT");
    }
    if (esp_modem_dte_ppp_is_connect(dte_drv)) {
        return esp_modem_dte_hang_up(dte_drv); /* ATH; clears ppp_connected */
    }
    at_cmd_hang_up_call(at); /* no call is fine too */
    return ESP_OK;
}

static void _modem_daemon_task(void *param)
{""")

    source = replace_once(source, """        case STAGE_ERROR:
            ESP_LOGE(TAG, "Modem in error state");
            break;
        default:""", """        case STAGE_ERROR:
            ESP_LOGE(TAG, "Modem in error state");
            break;
        case STAGE_REDIAL: /* shadenet patch */
            if (!esp_modem_dte_is_connected(dte_drv)) {
                g_modem_board->modem_stage = STAGE_STOP_PPP; /* its not-connected path */
                goto _stage_succeed;
            }
            iot_eth_stop(g_modem_board->eth_handle);
            vTaskDelay(pdMS_TO_TICKS(300));
            ret = shadenet_back_to_command(dte_drv);
            ESP_GOTO_ON_ERROR(ret, _ppp_abort, TAG, "Redial: modem not back in command mode");
            g_modem_board->modem_stage = STAGE_START_PPP;
            goto _stage_succeed;
        default:""")

    source = replace_once(source, """    xEventGroupWaitBits(g_modem_board->evt_hdl, MODEM_IDLE_BIT, pdTRUE, pdFALSE, portMAX_DELAY);
    return ESP_OK;
}""", """    /* shadenet patch: leave the bit set (usbh_modem_ppp_start waits for it) and do not wait
     * forever (a stop that ends in STAGE_ERROR or STAGE_DTE_LOSS never sets it). */
    EventBits_t bits = xEventGroupWaitBits(g_modem_board->evt_hdl, MODEM_IDLE_BIT, pdFALSE, pdFALSE, pdMS_TO_TICKS(30000));
    return (bits & MODEM_IDLE_BIT) ? ESP_OK : ESP_ERR_TIMEOUT;
}""")

    source += """
/* shadenet patch. Ask the daemon to dial again with the device attached; returns at once.
 * ESP_OK: queued (from RUNNING, IDLE or ERROR, the stages the daemon waits in).
 * ESP_ERR_NOT_FOUND: no device attached; the daemon dials by itself when one attaches.
 * ESP_ERR_INVALID_STATE: not installed, or busy (syncing, dialling, stopping); ask later. */
esp_err_t shadenet_usbh_modem_redial(void)
{
    ESP_RETURN_ON_FALSE(g_modem_board != NULL, ESP_ERR_INVALID_STATE, TAG, "Modem board not initialized");
    modem_stage_t stage = g_modem_board->modem_stage;
    if (stage == STAGE_DTE_LOSS) {
        return ESP_ERR_NOT_FOUND;
    }
    if (stage != STAGE_RUNNING && stage != STAGE_IDLE && stage != STAGE_ERROR) {
        return ESP_ERR_INVALID_STATE;
    }
    g_modem_board->modem_stage = STAGE_REDIAL;
    xEventGroupSetBits(g_modem_board->evt_hdl, MODEM_NEW_STAGE_BIT);
    return ESP_OK;
}
"""
    return source


if __name__ == "__main__":
    Path(sys.argv[2]).write_text(patch(Path(sys.argv[1]).read_text()))
