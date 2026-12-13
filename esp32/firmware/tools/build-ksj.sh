#!/bin/sh
# Build only. Each board gets separate IDF config, sources and Cargo outputs.
set -eu
fw=$(cd "$(dirname "$0")/.." && pwd -P)
board=${1:-}
case "$board" in
    esp32|heltec|multicell) shift ;;
    *) echo "Usage: $0 esp32|heltec|multicell [cargo build options]" >&2; exit 2 ;;
esac
out=${CARGO_TARGET_DIR:-"$fw/target/ksj-$board"}
mkdir -p "$out"
export CARGO_TARGET_DIR=$(cd "$out" && pwd -P)
components="$CARGO_TARGET_DIR/ksj-components.toml"
defaults="$fw/sdkconfig.defaults"
features=ksj-timer
chip=esp32s3
[ "$board" != esp32 ] || chip=esp32
{
    if [ "$board" = multicell ]; then
        sed "s#@FIRMWARE@#$fw#g" "$fw/components/multicell.toml"
        features=multicell,ksj-timer
        defaults="$defaults;$fw/sdkconfig.defaults.multicell"
    fi
    printf '\n[[extra_components]]\ncomponent_dirs = ["%s/components/ksj_timer"]\n' "$fw"
} > "$components"
cd "$fw"
# esp-idf-sys watches defaults files, but not external component sources.
# Change a comment-only defaults file whenever the C build inputs change so
# incremental builds cannot reuse stale BLE or modem objects.
stamp="$CARGO_TARGET_DIR/sdkconfig.ksj-inputs"
set_inputs() {
    cksum "$components" components/ksj_timer/*.c components/ksj_timer/*.h components/ksj_timer/CMakeLists.txt
    if [ "$board" = multicell ]; then
        cksum components/shadenet_multicell/*.[ch] components/shadenet_multicell/include/*.h \
            components/shadenet_multicell/tools/*.py components/shadenet_multicell/CMakeLists.txt
    fi
}
set_inputs > "$stamp.inputs"
sed 's/^/# /' "$stamp.inputs" > "$stamp.next"
if ! cmp -s "$stamp" "$stamp.next"; then
    mv "$stamp.next" "$stamp"
fi
rm -f "$stamp.inputs" "$stamp.next"
export ESP_IDF_SYS_EXTRA_COMPONENTS_FILE="$components"
export ESP_IDF_SDKCONFIG_DEFAULTS="$defaults;$fw/sdkconfig.defaults.ksj;$fw/sdkconfig.defaults.ksj-$board;$stamp"
exec cargo build --release --locked --target "xtensa-$chip-espidf" --features "$features" "$@"
