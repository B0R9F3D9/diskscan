#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

VERSION="${VERSION:-$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -n1)}"
PROFILE="${PROFILE:-dist}"
DIST="${DIST:-dist}"
BIN="diskscan"
ARM="aarch64-apple-darwin"
INTEL="x86_64-apple-darwin"
HOMEPAGE="${DISKSCAN_HOMEPAGE:-https://github.com/OWNER/diskscan}"

if [[ -z "$VERSION" ]]; then
		echo "cannot determine version from Cargo.toml" >&2
		exit 1
fi

# Prefer a rustup-managed toolchain: Homebrew's standalone rustc cannot
# cross-compile and does not share rustup's installed target libraries.
if command -v rustup >/dev/null 2>&1 && rustup run "${RUSTUP_TOOLCHAIN:-stable}" cargo -V >/dev/null 2>&1; then
		TOOLCHAIN="${RUSTUP_TOOLCHAIN:-stable}"
		SYSROOT="$(rustup run "$TOOLCHAIN" rustc --print sysroot)"
		# Some setups (Homebrew rustc + rustup) have a rustc on PATH that
		# ignores rustup's target libraries. Pin cargo/rustc to the toolchain.
		export PATH="$SYSROOT/bin:$PATH"
		export RUSTC="$SYSROOT/bin/rustc"
		export RUSTDOC="$SYSROOT/bin/rustdoc"
		CARGO_CMD=("$SYSROOT/bin/cargo")
		for target in "$ARM" "$INTEL"; do
				if ! rustup target list --installed --toolchain "$TOOLCHAIN" | grep -qx "$target"; then
						rustup target add --toolchain "$TOOLCHAIN" "$target"
				fi
		done
else
		CARGO_CMD=(cargo)
		echo "warning: rustup stable toolchain not found; cross-compilation may fail" >&2
fi

"${CARGO_CMD[@]}" build --profile "$PROFILE" --target "$ARM"
"${CARGO_CMD[@]}" build --profile "$PROFILE" --target "$INTEL"

STAGE="$DIST/$BIN-$VERSION"
rm -rf "$STAGE"
mkdir -p "$STAGE"
lipo -create \
		-output "$STAGE/$BIN" \
		"target/$ARM/$PROFILE/$BIN" \
		"target/$INTEL/$PROFILE/$BIN"
chmod +x "$STAGE/$BIN"
cp README.md LICENSE "$STAGE/"

if [[ -n "${CODESIGN_IDENTITY:-}" ]]; then
		codesign --force --options runtime --timestamp \
				--sign "$CODESIGN_IDENTITY" "$STAGE/$BIN"
		codesign --verify --strict --verbose=2 "$STAGE/$BIN"
fi

ARCHIVE="$DIST/$BIN-$VERSION-universal.tar.gz"
tar -czf "$ARCHIVE" -C "$DIST" "$BIN-$VERSION"
SHA256="$(shasum -a 256 "$ARCHIVE" | awk '{print $1}')"
URL="${DISKSCAN_DOWNLOAD_BASE:-$HOMEPAGE/releases/download/v$VERSION}/$BIN-$VERSION-universal.tar.gz"

sed \
		-e "s|@VERSION@|$VERSION|g" \
		-e "s|@SHA256@|$SHA256|g" \
		-e "s|@URL@|$URL|g" \
		-e "s|@HOMEPAGE@|$HOMEPAGE|g" \
		packaging/diskscan.rb.in > "$DIST/$BIN.rb"

echo "archive: $ARCHIVE"
echo "sha256:  $SHA256"
echo "formula: $DIST/$BIN.rb"
echo "binary:  $STAGE/$BIN"
