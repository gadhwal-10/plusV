# plusV

**Copy here. Paste anywhere.**

A secure, peer-to-peer clipboard bridge connecting Android, macOS and Windows over a local network. plusV lets you move text from one device to another without cloud services, accounts, or third-party clipboard servers. Devices pair directly, establish encrypted communication, and transfer clipboard content in real time — but only when you explicitly ask them to.

---

## Features

### Cross-Device Clipboard Transfer
- Transfer clipboard text between Android and desktop.
- Support both directions: Computer → Phone and Phone → Computer.
- One-tap transfer from the phone notification, Quick Settings tile, or in-app button; no need to reopen the app daily.
- Optional "auto-send on copy" for desktop → phone only, disabled by default and gated behind an explicit, revocable user switch.

### Privacy-First Architecture
- Local-network communication only.
- No cloud infrastructure, accounts, or telemetry.
- No internet connection required for local transfer.
- No persistent clipboard history or clipboard logging.
- Clipboard content is processed in memory and cleared on app exit.
- No SMS permissions, no OTP parsing, no contact access.

### End-to-End Encryption
- X25519 key exchange during device pairing.
- HKDF-SHA256 for directional session-key derivation.
- AES-256-GCM authenticated encryption.
- Fresh cryptographically random nonces.
- Replay protection using message counters.
- Six-digit pairing confirmation code verified on both devices.

### Secure Device Pairing
- Pair devices using a QR code shown on the desktop app.
- QR pairing requests expire after 2 minutes.
- Verify a six-digit confirmation code on both devices.
- Establish encrypted communication after successful pairing.
- Disconnect and unpair directly from the Android app or desktop tray.

### User-Controlled Sync
- One-time clipboard-transfer consent during first-run setup.
- Independent Computer → Phone and Phone → Computer switches.
- Disable both directions to stop all clipboard transfer.
- Desktop companion provides pairing and connection status without controlling phone permissions.
- Android uses a foreground service + persistent notification + Quick Settings tile so the user can send without opening the main app again.

### Lightweight Desktop Companion
- React Native application for macOS (`react-native-macos`) and Windows (`react-native-windows` embedded in a thin WPF/WinUI tray shell).
- Runs in the macOS menu bar or Windows system tray.
- Provides connection status, device pairing, and a "clear clipboard" action.
- Automatically handles incoming transfers while running.
- No main window when already paired.

---

## Architecture

plusV is organized as a TypeScript monorepo with three packages.

```text
plusV/
├── packages/
│   └── core/
│       ├── src/
│       │   ├── crypto/        # X25519, HKDF, AES-GCM, counters
│       │   ├── protocol/      # Message framing and validation
│       │   ├── pairing/       # QR payload + 6-digit verification
│       │   └── sync/          # Clipboard transfer policy (user-triggered)
│       └── tests/             # Core unit tests (strict mode, no `any`)
│
├── apps/
│   ├── desktop/
│   │   ├── src/
│   │   │   ├── main/          # App lifecycle, tray, native bridge
│   │   │   ├── renderer/      # Tray popover UI + pairing screen
│   │   │   └── tray/          # Menu bar / system tray integration
│   │   ├── macos/             # Swift/Obj-C clipboard + menu bar module
│   │   ├── windows/           # WPF/WinUI tray shell hosting RNW
│   │   └── release/
│   │
│   └── mobile/
│       ├── app/               # One-time setup screens + status
│       ├── components/        # Reusable UI components
│       ├── services/          # Networking, clipboard, foreground service
│       ├── android/           # Generated native Android project
│       │   └── kotlin/        # Foreground service, TileService, clipboard
│       └── release/
│
├── package.json
├── tsconfig.base.json
├── .gitignore
└── README.md
