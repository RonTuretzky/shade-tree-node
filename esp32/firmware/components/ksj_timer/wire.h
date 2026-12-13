#pragma once
#include <stdint.h>
#define KSJ_SERVICE 65472
#define KSJ_WRITE 65473
#define KSJ_NOTIFY 65474
static const uint8_t handshake[] = {142, 251, 6, 23, 12, 169, 104, 35, 123, 76, 210, 45, 223, 250, 102, 91, 79, 232};
static const uint8_t read_doors[] = {102, 241, 255, 119};
static const uint8_t open_door[4][10] = {{255, 79, 80, 69, 78, 0, 1, 255, 255, 254}, {255, 79, 80, 69, 78, 0, 2, 255, 255, 254}, {255, 79, 80, 69, 78, 0, 3, 255, 255, 254}, {255, 79, 80, 69, 78, 0, 4, 255, 255, 254}};
