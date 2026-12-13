#pragma once
#include "esp_err.h"
#include <stdbool.h>

// One boot-time start, after ShadeNet has initialized NVS. The NimBLE host
// serializes all interactions with the timer and the two Bluetooth links.
esp_err_t ksj_start(void);
bool ksj_show_key(void);
bool ksj_reserve_auto_restart(void);
