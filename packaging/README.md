# Wirebeam Distribution & Store Packaging

This directory contains ready-to-use manifests and native templates for distributing Wirebeam across desktop package managers and official app stores.

## Already Live (Direct Downloads)
Served from Cloudflare R2 (`wirebeam-releases`) via `https://wirebeam.io/releases/...`:
- **macOS (Apple Silicon & Intel):** `.dmg`, `.tar.gz`, `.sha256`
- **Linux (`x86_64` & `aarch64`):** `.tar.gz`, `.sha256`
- **Windows (`x86_64`):** `.zip`, `.sha256`
- **One-line installer:** `curl -fsSL https://wirebeam.io/install.sh | sh`

## Zero-Cost Package Managers

### Homebrew Cask (macOS)
File: `homebrew/Casks/wirebeam.rb`
1. Create a tap repository `github.com/workrr-ai/homebrew-tap` (or submit to `Homebrew/homebrew-cask` once notarized).
2. Copy `homebrew/Casks/wirebeam.rb` to `Casks/wirebeam.rb`.
3. Users install with:
   ```sh
   brew install --cask workrr-ai/tap/wirebeam
   ```

### winget (Windows)
File: `windows/winget/Wirebeam.Wirebeam.yaml`
1. Fork `microsoft/winget-pkgs`.
2. Copy the manifest to `manifests/w/Wirebeam/Wirebeam/0.2.12/Wirebeam.Wirebeam.yaml`.
3. Open a pull request against `microsoft/winget-pkgs`.
4. Users install with:
   ```powershell
   winget install Wirebeam.Wirebeam
   ```

## Official App Stores

> **Full native mobile projects are now in the repository** under `mobile/ios/` (SwiftUI + `NEPacketTunnelProvider`) and `mobile/android/` (Kotlin Jetpack Compose + `VpnService`). See **[`docs/MOBILE.md`](../docs/MOBILE.md)** for Xcode & Gradle build instructions.

### Apple App Store (iOS & Mac App Store) — $99/yr
Files:
- `apple/build-xcframework.sh` — builds `WirebeamFFI.xcframework` from `client/crates/wirebeam-ffi`.
- `apple/PacketTunnelProvider.swift` — `NEPacketTunnelProvider` extension template using `WirebeamFFI`.
- `apple/Wirebeam.entitlements` — required `packet-tunnel-provider` and App Group entitlements.

Steps:
1. Enroll in the [Apple Developer Program](https://developer.apple.com/programs/) ($99/yr).
2. Run `./packaging/apple/build-xcframework.sh` on macOS with Xcode installed.
3. Add the XCFramework to an Xcode project with a Host App target + Network Extension target using `PacketTunnelProvider.swift` and `Wirebeam.entitlements`.
4. Archive and upload via Xcode / App Store Connect.
5. For direct macOS `.dmg` distribution outside the Mac App Store, sign with a **Developer ID Application** certificate and notarize with `xcrun notarytool`.

### Microsoft Store (Windows MSIX) — ~$19 one-time
File: `windows/AppxManifest.xml`
1. Register in [Microsoft Partner Center](https://partner.microsoft.com/) (~$19 individual one-time fee).
2. Replace `CN=REPLACE_WITH_PARTNER_CENTER_PUBLISHER_ID` with your Partner Center Publisher ID.
3. Bundle `wirebeam-daemon.exe`, `wirebeam.exe`, `wintun.dll`, and logo assets under `Assets\`.
4. Package with `makeappx.exe pack /d <staging> /p Wirebeam.msix` and upload to Partner Center.

### Google Play (Android) — $25 one-time
Files:
- `android/build-android-libs.sh` — builds `libwirebeam_ffi.so` for `arm64-v8a`, `armeabi-v7a`, and `x86_64` via `cargo-ndk`.
- `android/WirebeamVpnService.kt` — `android.net.VpnService` template loading `wirebeam_ffi`.
- `android/AndroidManifest.xml` — required `BIND_VPN_SERVICE` and `INTERNET` declarations.

Steps:
1. Install the Android NDK and set `ANDROID_NDK_HOME`.
2. Run `./packaging/android/build-android-libs.sh` to populate `mobile/android/app/src/main/jniLibs/`.
3. Copy `WirebeamVpnService.kt` and `AndroidManifest.xml` (or use `mobile/android/` directly, which already receives `jniLibs/`).
4. Build a signed `.aab` (`./gradlew bundleRelease`) and upload in [Google Play Console](https://play.google.com/console/) ($25 one-time fee).
