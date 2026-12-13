#pragma once
#include <ctype.h>
#include <stdbool.h>
#include <string.h>

#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "shadenet_multicell.h"

#define SN_TAG "multicell"
/* Longest APN accepted (3GPP allows 100 octets). */
#define SN_APN_MAX 101

typedef struct {
    esp_netif_t *netif; /* written once by the slot's task, read by anyone (atomic) */
    int state;          /* sn_cell_state_t (atomic) */
    int redials;        /* (atomic) */
    char apn[SN_APN_MAX];
} sn_slot_t;

extern sn_slot_t sn_slots[SN_CELL_SLOTS];

void sn_set_state(int slot, sn_cell_state_t state);
bool sn_valid_apn(const char *apn);
esp_err_t sn_common_init(void);
