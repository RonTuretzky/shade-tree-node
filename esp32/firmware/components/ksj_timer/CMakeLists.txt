idf_component_register(
    SRCS "ksj_ble.c" "cabinet.c" "timer.c"
    INCLUDE_DIRS "."
    PRIV_REQUIRES bt nvs_flash esp_timer mbedtls)
