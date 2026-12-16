#!/usr/bin/env bash
# Build the documentation site: the mdBook in docs/book, the rustdoc of every
# workspace crate under api/, then check every internal link.
#
#   scripts/build-docs.sh                  # -> docs/book/book/index.html
#   MDBOOK=/path/to/mdbook scripts/build-docs.sh
set -euo pipefail
cd "$(dirname "$0")/.."

MDBOOK=${MDBOOK:-mdbook}
command -v "$MDBOOK" >/dev/null || { echo "mdbook not found: cargo install mdbook, or set MDBOOK" >&2; exit 1; }

"$MDBOOK" build docs/book
RUSTDOCFLAGS="${RUSTDOCFLAGS:--D warnings}" cargo doc --no-deps --workspace
rm -rf docs/book/book/api
cp -r target/doc docs/book/book/api
python3 scripts/check-docs.py docs/book/book
echo "docs site: docs/book/book/index.html"
