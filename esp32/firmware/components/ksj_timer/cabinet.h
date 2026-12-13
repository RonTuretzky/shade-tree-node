#pragma once

#include "timer.h"
#include "nvs.h"

bool cabinet_busy(void);
esp_err_t cabinet_init(nvs_handle_t storage);
void cabinet_reset(void);
void cabinet_tick(void);
bool cabinet_command(const uint8_t *data, size_t length);
void cabinet_status(uint8_t out[20]);
