/* Shared slot state and the link check. See include/shadenet_multicell.h. */
#include "cell_private.h"

#include "lwip/opt.h"
#include "netif/ppp/ppp_opts.h"

/* The bench raised MEMP_NUM_PPP_PCB to 2 with a project-wide define. ESP-IDF builds lwIP with
 * MEMP_MEM_MALLOC=1, under which PPP control blocks (like every pool but TCP PCBs) come from
 * the heap and the pool counts are not enforced, so two PPP links need no define. This
 * component cannot add a project-wide define from inside esp-idf-sys's build; if a future
 * ESP-IDF stops using MEMP_MEM_MALLOC, the build stops here instead of the second link
 * failing at run time. */
_Static_assert(MEMP_MEM_MALLOC == 1, "two PPP links rely on MEMP_MEM_MALLOC (see cell.c)");
_Static_assert(PPP_SUPPORT == 1, "CONFIG_LWIP_PPP_SUPPORT must be on for the multicell board");

sn_slot_t sn_slots[SN_CELL_SLOTS];

esp_netif_t *sn_cell_netif(int slot)
{
    if (slot < 0 || slot >= SN_CELL_SLOTS) return NULL;
    return __atomic_load_n(&sn_slots[slot].netif, __ATOMIC_ACQUIRE);
}

int sn_cell_state(int slot)
{
    if (slot < 0 || slot >= SN_CELL_SLOTS) return SN_CELL_OFF;
    return __atomic_load_n(&sn_slots[slot].state, __ATOMIC_RELAXED);
}

int sn_cell_redials(int slot)
{
    if (slot < 0 || slot >= SN_CELL_SLOTS) return 0;
    return __atomic_load_n(&sn_slots[slot].redials, __ATOMIC_RELAXED);
}

void sn_set_state(int slot, sn_cell_state_t state)
{
    __atomic_store_n(&sn_slots[slot].state, (int)state, __ATOMIC_RELAXED);
}

int sn_cell_link_up(int slot)
{
    esp_netif_t *netif = sn_cell_netif(slot);
    esp_netif_ip_info_t info;
    return netif && esp_netif_is_netif_up(netif) && esp_netif_get_ip_info(netif, &info) == ESP_OK &&
        info.ip.addr != 0;
}

bool sn_valid_apn(const char *apn)
{
    size_t len = apn ? strlen(apn) : 0;
    if (len == 0 || len >= SN_APN_MAX) return false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)apn[i];
        if (!isalnum(c) && c != '.' && c != '-' && c != '_') return false;
    }
    return true;
}

esp_err_t sn_common_init(void)
{
    /* Both are idempotent: ESP_ERR_INVALID_STATE means the default loop already exists. */
    esp_err_t err = esp_netif_init();
    if (err != ESP_OK) return err;
    err = esp_event_loop_create_default();
    return err == ESP_ERR_INVALID_STATE ? ESP_OK : err;
}
