#!/bin/sh
# Host-only. An optional path to ksj-vend-app also checks the timer core and
# cabinet command table against the operator app's actual sources.
set -eu
cd "$(dirname "$0")/../components/ksj_timer"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
flags="-std=c11 -Wall -Wextra -Werror -I."
${CC:-cc} ${CFLAGS:-} $flags timer.c test/countdown.c -o "$tmp/countdown"
"$tmp/countdown"
${CC:-cc} ${CFLAGS:-} $flags -pthread test/restart.c -o "$tmp/restart"
"$tmp/restart"
if [ "$#" -gt 0 ]; then
    source_dir="$1/firmware/esp32"
    cmp timer.c "$source_dir/main/timer.c"
    cmp timer.h "$source_dir/main/timer.h"
    node "$source_dir/wire.mjs" "$tmp/wire.h"
    cmp wire.h "$tmp/wire.h"
    echo "Timer core and cabinet profile match the operator app."
fi
