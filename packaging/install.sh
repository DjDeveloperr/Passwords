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
echo "  App:     ${BIN_DIR}/passwords"
echo "  Daemon:  ${BIN_DIR}/icp-keychaind (symlinked as icp-orion-daemon)"
echo "  Helpers: ${ICP_DIR}/orion-passkeys, ${ICP_DIR}/orion-export"
echo "  Service: ${SYSTEMD_DIR}/icp-orion-daemon.service"
echo "  Desktop: ${APP_DIR}/com.djdeveloperr.Passwords.desktop"
echo "  Icon:    ${ICON_DIR}/com.djdeveloperr.Passwords.svg"
