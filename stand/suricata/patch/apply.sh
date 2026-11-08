#!/bin/sh
# Применяет модуль OPC UA к исходникам Suricata 8.0.5 в каталоге $1 (по умолчанию — текущий).
set -e
SRC="${1:-.}"
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$SRC"
git apply --check "$HERE/core.patch"
git apply "$HERE/core.patch"
mkdir -p rust/src/applayeropcua
cp "$HERE"/applayeropcua/*.rs rust/src/applayeropcua/
echo "OPC UA module applied to $(pwd)"
