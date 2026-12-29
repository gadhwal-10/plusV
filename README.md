# plusV

**plusV** is a personal, local-network clipboard sync tool between an Android phone and a macOS or Windows computer.

- **Local only:** no cloud, no accounts, no telemetry, no internet required.
- **Encrypted end-to-end:** X25519 QR pairing (2-minute expiry), HKDF-SHA256 directional keys, AES-256-GCM with fresh random nonces and replay-protected counters.
- **Phone-only controls:** one-time consent prompt, **Computer to phone** and **Phone to computer** switches, and **Unpair** live only on the phone. The desktop tray/menu-bar app only shows status, pairing, and quit.
- **Foreground-only on Android:** no SMS permission, no notification-reading permission, no background service.
- **No clipboard logging or history:** only plain text up to 256 KB is synced; only a SHA-256 hash of the last text is held in memory to prevent echo loops.

---

## Monorepo structure

```text
plusV/
├── packages/core/     # @plusv/core — strict TS framing, X25519/HKDF/AES-GCM, sync policy & unit tests
├── apps/desktop/      # @plusv/desktop — Electron tray/menu-bar app (macOS & Windows)
└── apps/mobile/       # @plusv/mobile — Expo SDK 58 dev build (Android)
```

---

## Prerequisites

- **Node.js** `>= 20` and **npm**
- **Android Studio** (Android SDK, Platform-Tools/`adb`, and either an emulator or a real Android device with USB debugging enabled)
- **JDK 17** (or **JDK 21**) for Gradle builds (`java_home -v 17` on macOS)

---

## Development setup

```bash
npm install
npm run typecheck
npm test
```

### 1. Start the desktop app (macOS / Windows)

```bash
npm run desktop:start
```

- When **unpaired**, the Status and Pairing window opens automatically.
- When **already paired**, plusV runs quietly in the macOS menu bar / Windows system tray — click the **V+** icon to open **Status and Pairing**.

### 2. Run the Android development build

> **Why not Expo Go?** plusV uses `react-native-tcp-socket` and custom `blockedPermissions` in `app.json`, which require a development build rather than Expo Go.

On macOS with multiple JDKs installed, point `JAVA_HOME` at JDK 17 first:

```bash
export JAVA_HOME="$(/usr/libexec/java_home -v 17)"
export PATH="$JAVA_HOME/bin:$PATH"
```

Generate the Android project and build/install the dev client (with an emulator running or phone plugged in via USB):

```bash
npm --workspace=@plusv/mobile run prebuild:android
npm --workspace=@plusv/mobile run android
```

For JS-only reloads afterwards:

```bash
npm run mobile:start
```

---

## Pairing and first use

1. Open **Status and Pairing** from the desktop tray icon and click **Generate pairing QR** (valid for 2 minutes).
   - **Android emulator:** enter `10.0.2.2` in the desktop IP box before generating the QR code, click **Copy QR data (for emulator)**, and paste it into the phone app.
   - **Real phone (same Wi-Fi):** leave the desktop IP blank (auto-detects your LAN IP) and tap **Scan QR code** on the phone.
2. Verify the **6-digit confirmation code** matches on both devices.
3. Answer the one-time **Allow clipboard sync?** prompt on the phone.
4. Use **Computer to phone** and **Phone to computer** switches on the phone anytime. Turning both off stops all clipboard sending and receiving.
5. If your computer's LAN IP changes later, tap **Disconnect** on the phone, update **Host IP**, and tap **Connect**.

---

## Building the Android APK

### Option A: Local release or debug APK (no cloud account needed)

```bash
cd apps/mobile
npx expo prebuild --platform android
cd android
export JAVA_HOME="$(/usr/libexec/java_home -v 17)"   # or JDK 17 path on Windows
./gradlew assembleRelease
```

The APK is output to `apps/mobile/android/app/build/outputs/apk/release/app-release.apk`. Transfer it to your Android phone via USB and allow installing from unknown sources if prompted.

*(Note: Android requires release APKs to be signed. For personal testing you can also use `./gradlew assembleDebug` which outputs a debug-signed APK at `app/build/outputs/apk/debug/app-debug.apk`.)*

### Option B: EAS Build (APK profile included)

```bash
cd apps/mobile
npx eas-cli build --platform android --profile preview
```

`apps/mobile/eas.json` configures `preview` and `development` profiles to output installable `.apk` files.

---

## Building desktop installers

### macOS (`.dmg` and `.zip`)

```bash
npm run desktop:dist:mac
```

Outputs installers to `apps/desktop/release/`.

- Drag **plusV** to **Applications** and open it.
- Because personal builds are unsigned, macOS Gatekeeper may block the first launch: right-click **plusV.app** → **Open** (or **System Settings → Privacy & Security → Open Anyway**).
- The app sets `LSUIElement: true`, so it runs in the menu bar without a Dock icon.

### Windows (`.exe` NSIS installer)

Run on a Windows machine (recommended for signing/testing Windows installs):

```bash
npm run desktop:dist:win
```

Outputs the installer to `apps/desktop/release/`.

---

## Firewall rules & system prompts

plusV listens on **TCP port `45873`** on your local network only.

- **macOS:** On first run, if macOS asks *"Do you want the application 'plusV' to accept incoming network connections?"*, click **Allow**. To change it later: **System Settings → Network → Firewall → Options**.
- **Windows:** When Windows Defender Firewall prompts on first run, allow **Private networks** only (leave **Public networks** unchecked). To add the rule manually in an elevated PowerShell:
  ```powershell
  New-NetFirewallRule -DisplayName "plusV Local Sync" -Direction Inbound -Protocol TCP -LocalPort 45873 -Action Allow -Profile Private
  ```
- **Android camera prompt:** Appears **only** when you tap **Scan QR code**. Audio recording (`RECORD_AUDIO`) is explicitly blocked.
- **Android clipboard notifications (Android 12+):** Android displays a small toast (*"plusV pasted from your clipboard"*) when plusV reads the clipboard while open. Android does **not** allow ordinary apps to read the clipboard in the background, and plusV does not attempt to work around this.
- **No SMS / notification permissions:** `READ_SMS`, `RECEIVE_SMS`, `BIND_NOTIFICATION_LISTENER_SERVICE`, `POST_NOTIFICATIONS`, and `FOREGROUND_SERVICE` are explicitly blocked in `apps/mobile/app.json`.

---

## Security & privacy

Please read [SECURITY.md](./SECURITY.md) before turning on automatic sync — especially regarding **passwords and OTPs**.

---

## Testing

```bash
npm run typecheck
npm test
```

The `@plusv/core` test suite covers X25519/HKDF key derivation, AES-256-GCM encryption & nonce uniqueness, tampering & counter non-poisoning, replay/out-of-order rejection, QR expiry, oversized text/frame rejection, legacy plaintext frame rejection, echo-loop suppression, off switches, settings-before-sync gating, concealed content skipping, and background-write blocking.
