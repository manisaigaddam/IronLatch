#!/usr/bin/env bash
set -euo pipefail
umask 077

tool="$HOME/zcash-devtool-ironwood/target/release/zcash-devtool"
archive="$HOME/m1-nitro-smoke-payload.tar.gz"
bundle=$(mktemp -d)
cd "$bundle"

test "$(uname -m)" = x86_64
mkdir -p payload/lib
install -m 0755 "$tool" payload/zcash-devtool
ldd "$tool" > linked-libraries
if grep -F 'not found' linked-libraries; then
  echo 'Resolve the missing Ubuntu libraries before packaging.' >&2
  exit 1
fi
loader=$(awk '$1 ~ /^\// && $1 ~ /ld-linux/ {print $1}' linked-libraries)
test -f "$loader"
install -m 0755 "$loader" payload/loader
awk '$2 == "=>" && $3 ~ /^\// {print $3}' linked-libraries |
  while IFS= read -r library; do
    install -m 0644 "$library" "payload/lib/$(basename "$library")"
  done

head -c 32 /dev/zero | "$tool" wallet derive-address -n test --test-entropy-stdin |
  awk '/^Unified Address: utest1/ {print $3}' > payload/fixture.address
grep -Eq '^utest1[a-z0-9]+$' payload/fixture.address
tar -czf "$archive" payload
sha256sum "$archive"
