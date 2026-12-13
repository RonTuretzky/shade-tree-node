#pragma once
#include <stdatomic.h>
#include <stdbool.h>

// Only the Bluetooth host can hold or release TIMER_RUN. A Wi-Fi task
// reserving a reboot must exclude a simultaneous ARM on the other core.
enum ksj_owner { KSJ_IDLE, KSJ_RUN, KSJ_RESTART };
typedef atomic_int ksj_guard;

static inline bool ksj_claim(ksj_guard *guard, enum ksj_owner owner) {
    int idle = KSJ_IDLE;
    return atomic_compare_exchange_strong(guard, &idle, owner);
}
static inline void ksj_release_run(ksj_guard *guard) {
    int running = KSJ_RUN;
    atomic_compare_exchange_strong(guard, &running, KSJ_IDLE);
}
