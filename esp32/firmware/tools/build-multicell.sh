#!/bin/sh
# Build the multicell firmware (LILYGO T-SIM7670G-S3 + one USB PPP modem; see MULTICELL.md).
# Extra arguments go to cargo. Use a CARGO_TARGET_DIR of its own: sharing one with the Heltec
# build makes each switch rebuild ESP-IDF (different sdkconfig and components).
set -eu
FW=$(cd "$(dirname "$0")/.." && pwd); OUT=${CARGO_TARGET_DIR:-$FW/target}; mkdir -p "$OUT"
sed "s#@FIRMWARE@#$FW#g" "$FW/components/multicell.toml" > "$OUT/multicell-components.toml"
cd "$FW" && ESP_IDF_SYS_EXTRA_COMPONENTS_FILE="$OUT/multicell-components.toml" ESP_IDF_SDKCONFIG_DEFAULTS="$FW/sdkconfig.defaults;$FW/sdkconfig.defaults.multicell" exec cargo build --release --target xtensa-esp32s3-espidf --features multicell "$@"
