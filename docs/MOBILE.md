# Mobile Clients & Exit Nodes (Static IP)

Wirebeam ships native **iOS** (`mobile/ios/`) and **Android** (`mobile/android/`) clients powered by the shared Rust WireGuard engine in `client/crates/wirebeam-ffi`, plus full **Exit Node** routing and NAT across Linux, macOS, Windows, iOS, and Android.

## How Exit Nodes (Static IP) Work

An exit node is any approved Wirebeam device (for example, a small VPS with a static public IP) toggled as an **Exit Node** in the dashboard.

1. **Mark a server as an exit node:**
   - Open **Devices** in the Wirebeam dashboard and toggle **Exit Node → On** for your VPS.
   - The control plane pushes `self_is_exit_node: true` to that server over WebSocket.
   - `wirebeam-daemon` automatically enables OS IPv4 forwarding and outbound NAT (note: **exit-node NAT hosting is currently Linux-only**; macOS, Windows, iOS, and Android can *use* exit nodes but cannot host them yet):
     - **Linux:** `net.ipv4.ip_forward=1` + idempotent `iptables` `MASQUERADE` & `FORWARD` rules.
   - Security guardrails: the exit node only forwards internet-bound traffic whose source IP matches the sending peer's mesh IP and never bounces packets to another mesh `/16` IP.
   - For 1-click BYO-Cloud deployment (`exit.sh`, AWS CloudFormation `aws-egress-cfn.yaml`, `cloud-init`, Docker) and **Scoped CIDR Egress Routes**, see **[`docs/STATIC-EGRESS.md`](STATIC-EGRESS.md)**.

2. **Route a client through the exit node:**
   - **CLI:**
     ```sh
     wirebeam exit-node <server-name>
     wirebeam exit-node off
     ```
   - **macOS menu bar app:** Select the node from the **Exit Node (Static IP)** picker in the popover.
   - **iOS & Android apps:** Pick the node from **Exit Node (Static IP)**.
   - On desktop, `wirebeam-daemon` pins `/32` bypass host routes for the control plane, exit-node WAN endpoint, and TURN relay IP via your physical default gateway before installing split-default routes (`0.0.0.0/1` and `128.0.0.0/1`). On Android, `addDisallowedApplication(packageName)` prevents routing loops.

## Prebuilt Cloud Release Artifacts

On every release tag, `.github/workflows/release.yml` automatically builds and publishes mobile artifacts to Cloudflare R2 (`https://wirebeam.io/releases/`):

- **Android APK:** `Wirebeam-android.apk` (signed release APK; `release.yml` fails closed if Android signing secrets are absent and does not publish debug APKs) and `Wirebeam-android.sha256`.
- **iOS XCFramework:** `WirebeamFFI-ios.xcframework.zip` (`aarch64-apple-ios`, `aarch64-apple-ios-sim`, and universal macOS) and `WirebeamFFI-ios.sha256`.

## Building the iOS Client

Requirements: macOS with Xcode 16+, Rust (`rustup`), and optionally [XcodeGen](https://github.com/yonaskolb/XcodeGen).

```sh
# 1. Build WirebeamFFI.xcframework (iOS device, iOS Simulator, macOS universal)
./packaging/apple/build-xcframework.sh

# 2. Generate the Xcode project
cd mobile/ios
xcodegen generate

# 3. Open in Xcode, select your Apple Developer Team for both targets
#    (Wirebeam + PacketTunnelExtension), ensure App Group `group.io.wirebeam.app`
#    and Network Extension (Packet Tunnel) capabilities are enabled, then run.
open Wirebeam.xcodeproj
```

## Building the Android Client

Requirements: Android SDK + NDK (`ANDROID_NDK_HOME`), JDK 17, Rust (`rustup`).

```sh
# 1. Build libwirebeam_ffi.so into mobile/android/app/src/main/jniLibs
./packaging/android/build-android-libs.sh

# 2. Open mobile/android/ in Android Studio or build via Gradle
cd mobile/android
gradle assembleDebug
```

## Enrolling Mobile Devices

1. In the Wirebeam dashboard, open **Setup Keys** and create a key (optionally pre-approved).
2. Copy the `wb_join_...` join token.
3. In the iOS or Android app, tap **Enroll with Join Token**, paste the token, and toggle **Connected**.

Mobile clients share the core **BeamDNS** resolver from `wirebeam-core/src/dns.rs` via `wirebeam-ffi`. Local credentials are stored securely in **Apple Keychain** on iOS and **Android Keystore** on Android.
