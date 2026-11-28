#!/usr/bin/env bash
# Builds build/E2EE.xcframework with static libe2ee slices for:
#   ios-arm64, ios-arm64_x86_64-simulator, macos-arm64_x86_64
# The headers carry a module map so Swift can `import E2EECore` (same module
# name as the SwiftPM package; use one or the other in a given app).
set -euo pipefail

cd "$(dirname "$0")"
ROOT="$PWD"
OUT="$ROOT/build/xcframework"
XCF="$ROOT/build/E2EE.xcframework"
IOS_MIN=17.0
MACOS_MIN=13.0

SRCS=(src/primitives.c src/padme.c src/ratchet.c src/session.c src/serialize.c
      src/json.c src/dag.c third_party/monocypher/monocypher.c)
CFLAGS=(-Wall -Wextra -Werror -std=c11 -O2 -fvisibility=hidden
        -Iinclude -Isrc -Ithird_party/monocypher)

rm -rf "$OUT" "$XCF"
mkdir -p "$OUT/headers"

# build_slice <sdk> <target-triple> <name>
build_slice() {
    local sdk="$1" triple="$2" name="$3"
    local dir="$OUT/$name"
    local sysroot
    sysroot="$(xcrun --sdk "$sdk" --show-sdk-path)"
    mkdir -p "$dir"
    local objs=()
    for src in "${SRCS[@]}"; do
        local obj="$dir/$(basename "${src%.c}").o"
        xcrun --sdk "$sdk" clang "${CFLAGS[@]}" -target "$triple" -isysroot "$sysroot" \
            -c "$src" -o "$obj"
        objs+=("$obj")
    done
    xcrun --sdk "$sdk" libtool -static -o "$dir/libe2ee.a" "${objs[@]}"
    echo "built $name ($triple)"
}

build_slice iphoneos         "arm64-apple-ios${IOS_MIN}"            ios-arm64
build_slice iphonesimulator  "arm64-apple-ios${IOS_MIN}-simulator"  sim-arm64
build_slice iphonesimulator  "x86_64-apple-ios${IOS_MIN}-simulator" sim-x86_64
build_slice macosx           "arm64-apple-macos${MACOS_MIN}"        mac-arm64
build_slice macosx           "x86_64-apple-macos${MACOS_MIN}"       mac-x86_64

mkdir -p "$OUT/sim" "$OUT/mac"
lipo -create "$OUT/sim-arm64/libe2ee.a" "$OUT/sim-x86_64/libe2ee.a" -output "$OUT/sim/libe2ee.a"
lipo -create "$OUT/mac-arm64/libe2ee.a" "$OUT/mac-x86_64/libe2ee.a" -output "$OUT/mac/libe2ee.a"

cp include/e2ee.h include/e2ee_dag.h "$OUT/headers/"
cat > "$OUT/headers/module.modulemap" <<'EOF'
module E2EECore {
    header "e2ee.h"
    header "e2ee_dag.h"
    link framework "Security"
    export *
}
EOF

xcodebuild -create-xcframework \
    -library "$OUT/ios-arm64/libe2ee.a" -headers "$OUT/headers" \
    -library "$OUT/sim/libe2ee.a"       -headers "$OUT/headers" \
    -library "$OUT/mac/libe2ee.a"       -headers "$OUT/headers" \
    -output "$XCF"

echo "OK: $XCF"
