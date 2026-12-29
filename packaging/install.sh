#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_DIR="${HOME}/.local/bin"
APP_DIR="${HOME}/.local/share/applications"
ICON_DIR="${HOME}/.local/share/icons/hicolor/scalable/apps"
SYSTEMD_DIR="${HOME}/.config/systemd/user"
ICP_DIR="${XDG_CONFIG_HOME:-${HOME}/.config}/icp"

echo "Building Passwords + icp-keychaind (release workspace)..."
cargo build --release --workspace --manifest-path "${ROOT_DIR}/Cargo.toml"

mkdir -p "${BIN_DIR}" "${APP_DIR}" "${ICON_DIR}" "${SYSTEMD_DIR}" "${ICP_DIR}"
chmod 700 "${ICP_DIR}"

install -m 755 "${ROOT_DIR}/target/release/passwords" "${BIN_DIR}/passwords"
install -m 755 "${ROOT_DIR}/target/release/icp-keychaind" "${BIN_DIR}/icp-keychaind"
ln -sfn "${BIN_DIR}/icp-keychaind" "${BIN_DIR}/icp-orion-daemon"
ln -sfn "${BIN_DIR}/icp-keychaind" "${BIN_DIR}/icp-keychain-daemon"

# Drop-in Cirrus browser helpers (passkeys + credential export)
cat > "${ICP_DIR}/orion-passkeys" <<EOF
#!/bin/sh
exec "${BIN_DIR}/icp-keychaind" passkeys "\$@"
EOF
chmod 755 "${ICP_DIR}/orion-passkeys"

cat > "${ICP_DIR}/orion-export" <<EOF
#!/bin/sh
exec "${BIN_DIR}/icp-keychaind" export "\$@"
EOF
chmod 755 "${ICP_DIR}/orion-export"

install -m 644 "${ROOT_DIR}/packaging/passwords.desktop" "${APP_DIR}/com.djdeveloperr.Passwords.desktop"
install -m 644 "${ROOT_DIR}/packaging/passwords.svg" "${ICON_DIR}/com.djdeveloperr.Passwords.svg"
install -m 644 "${ROOT_DIR}/packaging/icp-orion-daemon.service" "${SYSTEMD_DIR}/icp-orion-daemon.service"

# Build Chrome/Firefox WebExtensions and install Native Messaging Host manifests
EXT_INSTALL_DIR="${HOME}/.local/share/passwords/browser-extension"
if [ -x "${ROOT_DIR}/browser-extension/build.sh" ]; then
  echo "Building Chrome & Firefox browser extensions..."
  "${ROOT_DIR}/browser-extension/build.sh"
  mkdir -p "${EXT_INSTALL_DIR}"
  rm -rf "${EXT_INSTALL_DIR}/chrome" "${EXT_INSTALL_DIR}/firefox" "${EXT_INSTALL_DIR}/passwords-firefox.xpi"
  cp -R "${ROOT_DIR}/browser-extension/dist/chrome" "${EXT_INSTALL_DIR}/chrome"
  cp -R "${ROOT_DIR}/browser-extension/dist/firefox" "${EXT_INSTALL_DIR}/firefox"
  if [ -f "${ROOT_DIR}/browser-extension/dist/passwords-firefox.xpi" ]; then
    cp "${ROOT_DIR}/browser-extension/dist/passwords-firefox.xpi" "${EXT_INSTALL_DIR}/passwords-firefox.xpi"
  fi
fi

echo "Installing Chrome & Firefox Native Messaging Host manifests..."
"${BIN_DIR}/icp-keychaind" install-browser-hosts --binary "${BIN_DIR}/icp-keychaind" >/dev/null

if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "${APP_DIR}" >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -f -t "${HOME}/.local/share/icons/hicolor" >/dev/null 2>&1 || true
fi
if command -v systemctl >/dev/null 2>&1; then
  systemctl --user daemon-reload >/dev/null 2>&1 || true
  systemctl --user enable --now icp-orion-daemon.service >/dev/null 2>&1 || true
  systemctl --user restart icp-orion-daemon.service >/dev/null 2>&1 || true
fi

echo "Installed:"
echo "  App:       ${BIN_DIR}/passwords"
echo "  Daemon:    ${BIN_DIR}/icp-keychaind (symlinked as icp-orion-daemon)"
echo "  Helpers:   ${ICP_DIR}/orion-passkeys, ${ICP_DIR}/orion-export, ${ICP_DIR}/native-messaging-host"
echo "  Chrome:    ${EXT_INSTALL_DIR}/chrome (Load unpacked in chrome://extensions)"
echo "  Firefox:   ${EXT_INSTALL_DIR}/passwords-firefox.xpi (or ${EXT_INSTALL_DIR}/firefox)"
echo "  Service:   ${SYSTEMD_DIR}/icp-orion-daemon.service"
echo "  Desktop:   ${APP_DIR}/com.djdeveloperr.Passwords.desktop"
echo "  Icon:      ${ICON_DIR}/com.djdeveloperr.Passwords.svg"
