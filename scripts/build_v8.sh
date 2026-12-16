#!/usr/bin/env bash
#
# Local ESP32 Marauder v8 build. Reproduces the CI v8 matrix row outside the
# repo so no vendored dependency leaks back into the tree.
#
# Usage: scripts/build_v8.sh
# Env:   V8BUILD_DIR (default ~/v8build), ARDUINO_CLI (default <scratch>/bin/arduino-cli)

set -euo pipefail

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
SCRATCH=${V8BUILD_DIR:-$HOME/v8build}
CLI=${ARDUINO_CLI:-$SCRATCH/bin/arduino-cli}
LIBDIR=$SCRATCH/libraries
OUT=$SCRATCH/out
FQBN='esp32:esp32:esp32c5:FlashSize=8M,PartitionScheme=default_8MB,PSRAM=enabled'
# Pin the core CI builds this row with. Later cores repackage C5 Bluetooth
# (libnimble is folded into libbt), which breaks the NimBLE-Arduino link.
CORE_VER=${V8_CORE_VER:-3.3.4}

mkdir -p "$SCRATCH/bin" "$LIBDIR" "$OUT"

log() { printf '==> %s\n' "$*"; }

# ---------------------------------------------------------------- toolchain ---
if [ ! -x "$CLI" ]; then
  if command -v arduino-cli >/dev/null 2>&1; then
    CLI=$(command -v arduino-cli)
  else
    log "installing arduino-cli into $SCRATCH/bin"
    curl -fsSL https://raw.githubusercontent.com/arduino/arduino-cli/master/install.sh \
      | BINDIR="$SCRATCH/bin" sh
  fi
fi

if ! "$CLI" core list 2>/dev/null | awk '{print $1, $2}' | grep -qx "esp32:esp32 $CORE_VER"; then
  log "installing esp32 core $CORE_VER"
  "$CLI" core update-index
  "$CLI" core install "esp32:esp32@$CORE_VER"
fi

# ---------------------------------------------------------------- TFT_eSPI ----
TFT_DIR=$SCRATCH/TFT_eSPI
if [ ! -d "$TFT_DIR/.git" ]; then
  log "cloning H4W9/TFT_eSPI (ESP32-C5)"
  git clone --depth 1 -b ESP32-C5 https://github.com/H4W9/TFT_eSPI "$TFT_DIR"
fi

log "applying User_Setup_marauder_v8.h as the TFT_eSPI setup"
cp "$REPO_ROOT/User_Setup_marauder_v8.h" "$TFT_DIR/User_Setup.h"

# Neutralise every numbered setup include, then point at the V8 one. The
# selection file uses `#include <User_Setup...>` for each candidate. The
# include must stay inside the USER_SETUP_LOADED guard and before the driver
# section, otherwise ILI9341_Defines.h is skipped.
git -C "$TFT_DIR" checkout -- User_Setup_Select.h
python3 - "$TFT_DIR/User_Setup_Select.h" <<'PY'
import re
import sys

path = sys.argv[1]
with open(path) as handle:
    lines = handle.readlines()

out = []
for line in lines:
    if re.match(r'\s*#include\s*<User_Setup', line):
        out.append(re.sub(r'^(\s*)', r'\1//', line))
    elif re.match(r'\s*#endif\s*//\s*USER_SETUP_LOADED', line):
        out.append('#include <User_Setup.h>  // ESP32 Marauder V8\n')
        out.append(line)
    else:
        out.append(line)

with open(path, 'w') as handle:
    handle.writelines(out)
PY

# ---------------------------------------------------------------- libraries ---
fetch() {
  local dir=$1 repo=$2 ref=$3
  if [ -d "$LIBDIR/$dir/.git" ]; then
    return
  fi
  log "fetching $repo @ $ref"
  git clone --depth 1 --branch "$ref" "https://github.com/$repo" "$LIBDIR/$dir"
}

fetch ESP32Ping marian-craciunescu/ESP32Ping 1.6
fetch AsyncTCP ESP32Async/AsyncTCP v3.4.8
fetch MicroNMEA stevemarple/MicroNMEA v2.0.6
fetch ESPAsyncWebServer ESP32Async/ESPAsyncWebServer v3.8.1
fetch NimBLE-Arduino h2zero/NimBLE-Arduino 2.3.8
fetch Adafruit_NeoPixel adafruit/Adafruit_NeoPixel 1.12.0
fetch ArduinoJson bblanchon/ArduinoJson v6.18.2
fetch LinkedList ivanseidel/LinkedList v1.3.3
fetch EspSoftwareSerial plerup/espsoftwareserial 8.1.0
fetch Adafruit_BusIO adafruit/Adafruit_BusIO 1.15.0
fetch Adafruit_MAX1704X adafruit/Adafruit_MAX1704X 1.0.2
fetch JPEGDecoder Bodmer/JPEGDecoder 1.8.0
fetch XPT2046_Touchscreen PaulStoffregen/XPT2046_Touchscreen v1.4
fetch lv_arduino lvgl/lv_arduino 3.0.0

# The TCA8418 driver ships with the repo, not via a tag.
TCA_DIR=$LIBDIR/Adafruit_TCA8418
if [ ! -d "$TCA_DIR" ]; then
  log "staging bundled Adafruit_TCA8418"
  cp -R "$REPO_ROOT/libraries/Adafruit_TCA8418" "$TCA_DIR"
fi

# ------------------------------------------------------------------- build ----
LIB_ARGS=(--library "$TFT_DIR" --library "$REPO_ROOT/libraries/Adafruit_TCA8418")
for dir in "$LIBDIR"/*; do
  LIB_ARGS+=(--library "$dir")
done

log "compiling for $FQBN"
set +e
"$CLI" compile \
  --fqbn "$FQBN" \
  --build-property "compiler.c.elf.extra_flags=-Wl,-zmuldefs" \
  --build-property "compiler.cpp.extra_flags=-DMARAUDER_V8" \
  --build-property "compiler.c.extra_flags=-DMARAUDER_V8" \
  "${LIB_ARGS[@]}" \
  --output-dir "$OUT" \
  --build-path "$SCRATCH/build" \
  --warnings none "$REPO_ROOT/esp32_marauder"
status=$?
set -e

if [ "$status" -ne 0 ]; then
  echo "build failed" >&2
  exit "$status"
fi

log "build output"
ls -l "$OUT"/*.bin
