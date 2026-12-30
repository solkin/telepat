#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_AAR="${1:-$SCRIPT_DIR/../android/app/libs/telepat-core.aar}"
mkdir -p "$(dirname "$OUT_AAR")"

if [[ -z "${ANDROID_HOME:-}" ]]; then
  export ANDROID_HOME="$HOME/Library/Android/sdk"
fi
if [[ -z "${ANDROID_NDK_HOME:-}" ]]; then
  NDK_DIR="$(ls -1d "$ANDROID_HOME"/ndk/* 2>/dev/null | sort -V | tail -n 1)"
  if [[ -z "$NDK_DIR" ]]; then
    echo "ERROR: Android NDK not found under $ANDROID_HOME/ndk" >&2
    exit 1
  fi
  export ANDROID_NDK_HOME="$NDK_DIR"
fi

cd "$SCRIPT_DIR"
gomobile bind \
  -v \
  -trimpath \
  -ldflags="-s -w" \
  -target=android/arm64,android/amd64 \
  -androidapi 26 \
  -javapkg=app.telepat.core \
  -o "$OUT_AAR" \
  ./pkg/mobile

echo "Built $OUT_AAR ($(du -h "$OUT_AAR" | awk '{print $1}'))"
