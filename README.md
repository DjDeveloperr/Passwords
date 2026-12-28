# Passwords

A native macOS-style **iCloud Keychain & Passwords** app for Linux written in Rust, powered by [cupertino-kit](https://github.com/DjDeveloperr/cupertino-kit), [Rune](https://github.com/anomalyco/rune), [libglass](https://github.com/DjDeveloperr/libglass), and your local [iCloud-Keychain-for-Linux](https://github.com/DjDeveloperr/iCloud-Keychain-for-Linux) daemon.

## Features

- **Apple Passwords Design** — 3-column macOS Sequoia/Tahoe layout with Liquid Glass sidebar (`libglass` 240 Hz optical frost on Hyprland + solid fallback elsewhere), 2-column category tile grid (**All**, **Passkeys**, **Codes**, **Wi-Fi**, **Security**), Shared Groups, and inset-grouped detail cards.
- **Passwords & Live 2FA Verification Codes** — First-class **Codes** view with large tabular `482 917` verification codes, smooth animated 30-second radial countdown rings, and automatic daemon rollover refresh without ever exposing raw TOTP secrets.
- **Easy Sign-In Onboarding** — Native Apple Account onboarding right inside the app (Apple ID + Password → 6-digit Apple 2FA → Trusted Device Passcode escrow picker → automatic encrypted sync).
- **Automatic Cirrus Integration** — Shares the exact same `icp-keychain.sock` / `icp-orion.sock` encrypted daemon with [Cirrus](https://github.com/DjDeveloperr/Cirrus) (single login, single hardware-backed session, single sync schedule) and opens websites directly in Cirrus.
- **Strictly Read-Only & Secure** — Never writes to iCloud CloudKit; masks passwords until revealed; copies secrets using Wayland password-hinted auto-clearing clipboard (30 s); supports manual Lock and Touch ID / PAM / polkit authentication.

## Quick Start

```bash
cargo build --release
./packaging/install.sh
```

Run with realistic demo data (no iCloud account required):

```bash
passwords --mock
```

## Keyboard Shortcuts

| Shortcut | Action |
| --- | --- |
| `Ctrl+F` or `/` | Focus search |
| `↑` / `↓` | Navigate items |
| `Ctrl+C` | Copy selected password (auto-clears after 30 s) |
| `Ctrl+Shift+C` | Copy selected 2FA verification code |
| `Ctrl+R` | Sync iCloud Keychain now |
| `Ctrl+L` | Lock vault |
| `Ctrl+,` | Open Settings |
| `Esc` | Close modal or clear search |

## License

MIT — see [LICENSE](LICENSE).
