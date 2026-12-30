#!/bin/sh
# Build the malware scanner for both kinds of Mac: packaging/build_scanner.sh OUTPUT_FILE
# YARA (BSD licence) is downloaded once, checked against a fixed SHA-256, and only the parts Apple's rules need are built in.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
out=$1
cache=${CLOAKWATCH_BUILD:-$HOME/Library/Caches/cloakwatch-build}
want=1f87056fcb10ee361936ee7b0548444f7974612ebb0e681734d8de7df055d1ec
mkdir -p "$cache"
tar="$cache/yara-4.5.2.tar.gz"
[ -f "$tar" ] || curl -sSfL --proto '=https' -o "$tar" https://github.com/VirusTotal/yara/archive/refs/tags/v4.5.2.tar.gz
[ "$(shasum -a 256 "$tar" | cut -d' ' -f1)" = "$want" ] || { echo "The YARA download is not the expected file." >&2; rm "$tar"; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
tar -xzf "$tar" -C "$work"
lib="$work/yara-4.5.2/libyara"
printf 'MODULE(hash)\n' > "$lib/modules/module_list"
for arch in arm64 x86_64; do
  clang -O2 -w -target "$arch-apple-macos11.0" -DHASH_MODULE -DHAVE_COMMONCRYPTO_COMMONCRYPTO_H -DUSE_MACH_PROC -DBUCKETS_128 -DCHECKSUM_1B \
    -DHAVE_STDBOOL_H -DHAVE_STRLCPY -DHAVE_STRLCAT -DHAVE_MEMMEM -DHAVE_TIMEGM -D_DARWIN_C_SOURCE -DNDEBUG \
    -I"$lib" -I"$lib/include" "$root/scanner/scan.c" "$lib"/*.c "$lib/modules/hash/hash.c" "$lib/proc/mach.c" -o "$work/scan-$arch"
done
lipo -create "$work/scan-arm64" "$work/scan-x86_64" -output "$out"
cp "$work/yara-4.5.2/COPYING" "$(dirname "$out")/YARA-LICENSE"
echo "$out"
