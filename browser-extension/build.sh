#!/usr/bin/env bash
set -euo pipefail

EXT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DIST_DIR="${EXT_DIR}/dist"
CHROME_DIR="${DIST_DIR}/chrome"
FIREFOX_DIR="${DIST_DIR}/firefox"
FIREFOX_XPI="${DIST_DIR}/passwords-firefox.xpi"

# Regenerate PNG icons from SVG if rsvg-convert is available and any PNG is missing.
if command -v rsvg-convert >/dev/null 2>&1; then
  for sz in 16 32 48 128; do
    if [ ! -f "${EXT_DIR}/icons/icon-${sz}.png" ] || [ "${EXT_DIR}/icons/icon.svg" -nt "${EXT_DIR}/icons/icon-${sz}.png" ]; then
      rsvg-convert -w "${sz}" -h "${sz}" "${EXT_DIR}/icons/icon.svg" -o "${EXT_DIR}/icons/icon-${sz}.png"
    fi
  done
fi

rm -rf "${CHROME_DIR}" "${FIREFOX_DIR}" "${FIREFOX_XPI}"
mkdir -p "${CHROME_DIR}" "${FIREFOX_DIR}"

# Assemble Chrome / Chromium / Brave / Vivaldi / Edge bundle
cp -R "${EXT_DIR}/src" "${CHROME_DIR}/src"
cp -R "${EXT_DIR}/icons" "${CHROME_DIR}/icons"
cp "${EXT_DIR}/manifest.chrome.json" "${CHROME_DIR}/manifest.json"

# Assemble Firefox / LibreWolf / Zen bundle
cp -R "${EXT_DIR}/src" "${FIREFOX_DIR}/src"
cp -R "${EXT_DIR}/icons" "${FIREFOX_DIR}/icons"
cp "${EXT_DIR}/manifest.firefox.json" "${FIREFOX_DIR}/manifest.json"

# Package Firefox XPI (ZIP archive rooted at firefox dist directory)
if command -v zip >/dev/null 2>&1; then
  (cd "${FIREFOX_DIR}" && zip -qr "${FIREFOX_XPI}" .)
elif command -v python3 >/dev/null 2>&1; then
  python3 - "${FIREFOX_DIR}" "${FIREFOX_XPI}" <<'PY'
import os, sys, zipfile
src_dir, dst_xpi = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(dst_xpi, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for root, _, files in os.walk(src_dir):
        for fn in sorted(files):
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, src_dir)
            zf.write(full, rel)
PY
else
  echo "warning: neither 'zip' nor 'python3' found; skipped passwords-firefox.xpi" >&2
fi

echo "Built browser extensions:"
echo "  Chrome / Chromium: ${CHROME_DIR}"
echo "  Firefox unpacked:  ${FIREFOX_DIR}"
if [ -f "${FIREFOX_XPI}" ]; then
  echo "  Firefox XPI:       ${FIREFOX_XPI}"
fi
