/*
 * Modem bring-up for the multi-eSIM ShadeNet node (cargo feature `multicell`).
 *
 * Two cellular slots, each a PPP netif of its own:
 *   slot 0: the LILYGO T-SIM7670G-S3's onboard SIM7670G on UART1 (esp_modem 2.1.0, patched);
 *   slot 1: one external USB PPP modem on the S3's native USB port in host mode
 *           (iot_usbh_modem 2.2.0).
 *
 * Adapted from the dual-cell bench firmware (esp32-dualcell, main/uart_modem.c and
 * main/usb_modem.c). What differs: the APN and USB ids are run-time arguments (they come
 * from the firmware's NVS settings), nothing aborts the chip, and each slot has a small
 * supervisor task that dials again when its PPP link stays down. There is no Wi-Fi, no
 * fallback route and no SIM PIN entry: a SIM that asks for a PIN leaves its slot blocked.
 *
 * The Rust side (src/multicell/) reads each slot's netif live (name, address, DNS) and binds
 * every socket of that slot's node to it.
 */
#pragma once

#include <stdint.h>
#include "esp_err.h"
#include "esp_netif.h"

#ifdef __cplusplus
extern "C" {
#endif

#define SN_CELL_SLOTS 2
#define SN_CELL_SLOT_UART 0
#define SN_CELL_SLOT_USB 1

/* A slot's driver state. The link itself (netif up with an address) is read from the netif. */
typedef enum {
    SN_CELL_OFF = 0,      /* never started */
    SN_CELL_STARTING = 1, /* driver bring-up, modem sync, waiting for the USB device */
    SN_CELL_BLOCKED = 2,  /* SIM not ready (absent, or asks for a PIN): re-checked slowly */
    SN_CELL_FAILED = 3,   /* bring-up failed; retried with back-off */
    SN_CELL_DATA = 4,     /* PPP dialled (data mode); see the netif for the link */
    SN_CELL_REDIAL = 5,   /* link stayed down; leaving data mode and dialling again */
} sn_cell_state_t;

/* Start slot 0 (onboard SIM7670G). Returns at once; bring-up runs on the slot's own task.
 * `apn` is copied. ESP_ERR_INVALID_STATE if already started. */
esp_err_t sn_cell_start_uart(const char *apn);

/* Start slot 1 (USB PPP modem with these descriptor values). Returns at once. `apn` is
 * copied. `ppp_itf` is the PPP (modem) interface number read from the device's descriptors. */
esp_err_t sn_cell_start_usb(const char *apn, uint16_t vid, uint16_t pid, int ppp_itf);

/* The slot's PPP netif, or NULL while it has none. Read it again for every use: never cache. */
esp_netif_t *sn_cell_netif(int slot);

/* The slot's sn_cell_state_t. */
int sn_cell_state(int slot);

/* How many times the slot's supervisor has dialled again after a lost link. */
int sn_cell_redials(int slot);

/* Link check in one place: netif present, up, and holding an IPv4 address. */
int sn_cell_link_up(int slot);

#ifdef __cplusplus
}
#endif
