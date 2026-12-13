"""Generate a guarded esp_modem 2.1.0 event-isolation fix. Never edit the SDK/cache."""
import hashlib
import sys
from pathlib import Path

EXPECTED_SHA = "87353f9a726491d9f46c131e232113ce9b78a568a98b7444d10f2688785fe1f7"


def patch(source):
    if hashlib.sha256(source.encode()).hexdigest() != EXPECTED_SHA:
        raise ValueError("esp_modem_netif.cpp changed; review the event-isolation patch before building")
    source = source.replace("namespace esp_modem {", """namespace esp_modem {

// Local dualcell fix: IP events carry ip_event_got_ip_t with the originating netif.
static void bound_ip_connected(void *netif, esp_event_base_t base, int32_t id, void *data)
{
    if (data && static_cast<ip_event_got_ip_t *>(data)->esp_netif == netif) {
        esp_netif_action_connected(netif, base, id, data);
    }
}

static void bound_ip_disconnected(void *netif, esp_event_base_t base, int32_t id, void *data)
{
    if (data && static_cast<ip_event_got_ip_t *>(data)->esp_netif == netif) {
        esp_netif_action_disconnected(netif, base, id, data);
    }
}
""", 1)
    # Only registrations/unregistrations are changed; wrappers still call the real IDF actions.
    source = source.replace("IP_EVENT_PPP_GOT_IP, esp_netif_action_connected", "IP_EVENT_PPP_GOT_IP, bound_ip_connected")
    source = source.replace("IP_EVENT_PPP_LOST_IP, esp_netif_action_disconnected", "IP_EVENT_PPP_LOST_IP, bound_ip_disconnected")
    source = source.replace("""if (event_id > NETIF_PPP_ERRORNONE && event_id < NETIF_PP_PHASE_OFFSET) {""", """if (event_id > NETIF_PPP_ERRORNONE && event_id < NETIF_PP_PHASE_OFFSET) {
        // NETIF_PPP_STATUS data is a copied esp_netif_t pointer in ESP-IDF 5.5.
        if (!event_data || *static_cast<esp_netif_t **>(event_data) != ppp->driver.base.netif) {
            return;
        }""", 1)
    return source


if __name__ == "__main__":
    Path(sys.argv[2]).write_text(patch(Path(sys.argv[1]).read_text()))
