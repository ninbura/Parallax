#!/usr/bin/env bash
# Build the embedded web GUI assets (Tailwind CSS v4.3.5 + Dioxus 0.7 WASM)
# into crates/parallax-gui/dist/ without requiring Node or npm.
#
# Both standalone tools (tailwindcss and wasm-bindgen) are downloaded once into
# PARALLAX_GUI_TOOLS_CACHE (default ~/.cache/parallax-gui-tools) and verified
# against pinned SHA-256 checksums.

set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
DIST="${PARALLAX_GUI_DIST:-$ROOT/crates/parallax-gui/dist}"
CACHE="${PARALLAX_GUI_TOOLS_CACHE:-$HOME/.cache/parallax-gui-tools}"

TAILWIND_VERSION="v4.3.5"
WASM_BINDGEN_VERSION="0.2.130"

os=$(uname -s)
arch=$(uname -m)
is_musl=0
if [ "$os" = "Linux" ] && { ldd --version 2>&1 || true; } | grep -qi musl; then
    is_musl=1
fi

verify_sha256() {
    local expected="$1"
    local file="$2"
    if command -v sha256sum >/dev/null 2>&1; then
        printf '%s  %s\n' "$expected" "$file" | sha256sum -c -
    else
        printf '%s  %s\n' "$expected" "$file" | shasum -a 256 -c -
    fi
}

case "$os:$arch:$is_musl" in
    Linux:x86_64:0)
        TW_ASSET="tailwindcss-linux-x64"
        TW_SHA256="e47695cee3f0d90623a91f3939b08bdee610eb5ad99340adff9d4145b284d6cc"
        WB_TARGET="x86_64-unknown-linux-musl"
        WB_SHA256="9687f3bb551b9f66f37ed32a40d7913a00f7962db653054e56857bc306c3227f"
        ;;
    Linux:x86_64:1)
        TW_ASSET="tailwindcss-linux-x64-musl"
        TW_SHA256="bb050edd13f15006d872a9bb1772b908618a8df6806d30bf095cba26a09e640b"
        WB_TARGET="x86_64-unknown-linux-musl"
        WB_SHA256="9687f3bb551b9f66f37ed32a40d7913a00f7962db653054e56857bc306c3227f"
        ;;
    Linux:aarch64:0|Linux:arm64:0)
        TW_ASSET="tailwindcss-linux-arm64"
        TW_SHA256="ffcd0d21dbd7c605dc12743ff0c0b47debc963c86b399674084c1c8f2c96ecad"
        WB_TARGET="aarch64-unknown-linux-musl"
        WB_SHA256="99ffc93ce80081b91632e2b539b782821a8f3439ab0fddc645287462b2f55d3d"
        ;;
    Linux:aarch64:1|Linux:arm64:1)
        TW_ASSET="tailwindcss-linux-arm64-musl"
        TW_SHA256="564dad3028c029b0c69042c66a7a79873ed7289b73fcb7b37973fbf79cb9a32f"
        WB_TARGET="aarch64-unknown-linux-musl"
        WB_SHA256="99ffc93ce80081b91632e2b539b782821a8f3439ab0fddc645287462b2f55d3d"
        ;;
    Darwin:arm64:0|Darwin:aarch64:0)
        TW_ASSET="tailwindcss-macos-arm64"
        TW_SHA256="f3f4f5d1727e2b693b8f1c9a1492b5dd87008c86ea286bee1589cb458e6235fc"
        WB_TARGET="aarch64-apple-darwin"
        WB_SHA256="b90ddb9357f584b1af897d58ad77e4cce2b48fc17e2a967bc249a87f72809444"
        ;;
    Darwin:x86_64:0)
        TW_ASSET="tailwindcss-macos-x64"
        TW_SHA256="a63702686a3ed048b3135d84a73be49ea9d47f880c9b20e54b3ef60934ad8cdf"
        WB_TARGET="x86_64-apple-darwin"
        WB_SHA256="eb209c115b7cb95832423c1aa3f4d06d6c53f63ef74fc4b6fb79ef0b2eea5f10"
        ;;
    *)
        echo "unsupported host platform: $os $arch (musl=$is_musl)" >&2
        exit 1
        ;;
esac

mkdir -p "$CACHE" "$DIST"

TW_BIN="$CACHE/tailwindcss-$TAILWIND_VERSION-$TW_ASSET"
if [ ! -x "$TW_BIN" ]; then
    tmp=$(mktemp "$CACHE/.tw.XXXXXX")
    trap 'rm -f "$tmp"' EXIT
    curl -fsSL "https://github.com/tailwindlabs/tailwindcss/releases/download/$TAILWIND_VERSION/$TW_ASSET" -o "$tmp"
    verify_sha256 "$TW_SHA256" "$tmp"
    chmod +x "$tmp"
    mv "$tmp" "$TW_BIN"
    trap - EXIT
fi

WB_BIN="$CACHE/wasm-bindgen-$WASM_BINDGEN_VERSION-$WB_TARGET"
if [ ! -x "$WB_BIN" ]; then
    tmp_dir=$(mktemp -d "$CACHE/.wb.XXXXXX")
    trap 'rm -rf "$tmp_dir"' EXIT
    tarball="wasm-bindgen-$WASM_BINDGEN_VERSION-$WB_TARGET.tar.gz"
    curl -fsSL "https://github.com/wasm-bindgen/wasm-bindgen/releases/download/$WASM_BINDGEN_VERSION/$tarball" -o "$tmp_dir/$tarball"
    verify_sha256 "$WB_SHA256" "$tmp_dir/$tarball"
    tar -xzf "$tmp_dir/$tarball" -C "$tmp_dir"
    mv "$tmp_dir/wasm-bindgen-$WASM_BINDGEN_VERSION-$WB_TARGET/wasm-bindgen" "$WB_BIN"
    chmod +x "$WB_BIN"
    rm -rf "$tmp_dir"
    trap - EXIT
fi

echo "==> Compiling Tailwind CSS ($TAILWIND_VERSION) -> $DIST/app.css"
"$TW_BIN" \
    -i "$ROOT/crates/parallax-gui/assets/input.css" \
    -o "$DIST/app.css" \
    --minify

echo "==> Building parallax-gui-web (wasm32-unknown-unknown, release)"
cargo build --manifest-path "$ROOT/Cargo.toml" \
    --release --target wasm32-unknown-unknown -p parallax-gui-web

WASM_IN="$ROOT/target/wasm32-unknown-unknown/release/parallax_gui_web.wasm"
echo "==> Running wasm-bindgen ($WASM_BINDGEN_VERSION) -> $DIST/"
rm -rf "$DIST/snippets"
"$WB_BIN" \
    --target web \
    --no-typescript \
    --out-dir "$DIST" \
    "$WASM_IN"

ls -lh "$DIST/app.css" "$DIST/parallax_gui_web.js" "$DIST/parallax_gui_web_bg.wasm"
