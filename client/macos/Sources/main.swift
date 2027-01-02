import AppKit
import SwiftUI
import Foundation
import CryptoKit
import Darwin

// MARK: - Models

struct DeviceConfig: Codable {
    var control_url: String
    var network_id: String
    var network_name: String?
    var cidr_prefix: String?
    var node_id: String
    var node_name: String
    var dns_suffix: String
    var ipv4_cidr: String
    var device_token: String
    var public_key: String
    var private_key_path: String
}

struct NetworkProfile: Codable {
    var control_url: String
    var network_id: String
    var network_name: String?
    var cidr_prefix: String?
    var node_id: String
    var node_name: String
    var dns_suffix: String
    var ipv4_cidr: String
    var device_token: String
    var public_key: String
    var private_key_path: String
    var enabled: Bool

    init(config: DeviceConfig, enabled: Bool) {
        self.control_url = config.control_url
        self.network_id = config.network_id
        self.network_name = config.network_name
        self.cidr_prefix = config.cidr_prefix
        self.node_id = config.node_id
        self.node_name = config.node_name
        self.dns_suffix = config.dns_suffix
        self.ipv4_cidr = config.ipv4_cidr
        self.device_token = config.device_token
        self.public_key = config.public_key
        self.private_key_path = config.private_key_path
        self.enabled = enabled
    }
}

struct MultiNetworkConfig: Codable {
    var control_url: String
    var user_token: String?
    var networks: [NetworkProfile]
}

struct NetworkStatusEntry: Codable, Identifiable {
    let network_id: String
    let network_name: String
    let dns_suffix: String
    let cidr_prefix: String?
    let connected: Bool
    let state: MeshState?
    var id: String { network_id }
}

struct RemoteNetwork: Identifiable {
    let id: String
    let name: String
    let dns_suffix: String
    let cidr_prefix: String
    let role: String
    var connected: Bool
    var selfIp: String = ""
    var selfName: String = ""
    var peers: [PeerInfo] = []
}

struct PeerInfo: Codable, Identifiable {
    let id: String
    let name: String
    let ipv4_cidr: String
    let online: Bool
    let approved: Bool
    let is_exit_node: Bool?

    var ipv4: String {
        ipv4_cidr.split(separator: "/").first.map(String.init) ?? ipv4_cidr
    }
}

struct DisplayPeer: Identifiable {
    let peer: PeerInfo
    let networkName: String
    var id: String { peer.id }
}

struct MeshState: Codable {
    let self_name: String?
    let self_ipv4: String
    let self_is_exit_node: Bool?
    let active_exit_node: String?
    let network_name: String?
    let dns_suffix: String
    let approved: Bool
    let peers: [PeerInfo]
}

struct IpcResponse: Codable {
    let ok: Bool
    let message: String
    let state: MeshState?
    let networks: [NetworkStatusEntry]?
}

struct ReleaseTarget: Codable {
    let url: String
    let sha256: String
    let sig: String?
}

struct ReleaseManifest: Codable {
    let version: String
    let build: String
    let published_at: String?
    let force_after_hours: Int?
    let sig: String?
    let targets: [String: ReleaseTarget]
}

// MARK: - State & Daemon Manager

@MainActor
final class WirebeamModel: ObservableObject {
    @Published var config: DeviceConfig?
    @Published var isConnected = false
    @Published var isBusy = false
    @Published var errorMessage: String?
    @Published var peers: [PeerInfo] = []
    @Published var displayPeers: [DisplayPeer] = []
    @Published var networkItems: [RemoteNetwork] = []
    @Published var activeExitNodeId: String?
    @Published var liveDnsSuffix: String?
    @Published var liveSelfIp: String?
    @Published var togglingNetworkId: String?
    private var multiConfig: MultiNetworkConfig?
    private var lastRemoteFetch: Date = .distantPast
    @Published var copiedLabel: String?
    @Published var emailInput: String = UserDefaults.standard.string(forKey: "wirebeam.lastEmail") ?? "" {
        didSet {
            let trimmed = emailInput.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty {
                UserDefaults.standard.set(trimmed, forKey: "wirebeam.lastEmail")
            }
        }
    }
    @Published var codeInput = ""
    @Published var awaitingCode = false
    @Published var networkIdInput = ""
    @Published var authKeyInput = ""
    @Published var useSetupKey = false
    @Published var availableUpdate: ReleaseManifest?
    @Published var autoUpdateCountdown: String?
    @Published var isUpdating = false
    @Published var isCheckingUpdates = false
    @Published var isUpToDate = false
    @Published var updateStatus: String?

    private var daemonProcess: Process?
    private var pollTimer: Timer?
    private var updateTimer: Timer?
    #if WIREBEAM_DEV
    private let controlBase = "https://dev.wirebeam.io"
    private let releasesBase = "https://dev.wirebeam.io/releases"
    let appDisplayName = "Wirebeam Dev"
    #else
    private let controlBase = "https://app.wirebeam.io"
    private let releasesBase = "https://wirebeam.io/releases"
    let appDisplayName = "Wirebeam"
    #endif
    let currentVersion = (Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String) ?? "0.1.0"
    private let currentBuild = (Bundle.main.infoDictionary?["CFBundleVersion"] as? String) ?? "1"
    private let socketPath = "/var/run/wirebeam/daemon.sock"
    private let launchDaemonPlist = "/Library/LaunchDaemons/io.wirebeam.daemon.plist"
    @Published var systemTunnelEnabled = FileManager.default.fileExists(atPath: "/Library/LaunchDaemons/io.wirebeam.daemon.plist")

    private var configDir: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".config/wirebeam", isDirectory: true)
    }

    private var configURL: URL {
        configDir.appendingPathComponent("state.json")
    }

    private var networksURL: URL {
        configDir.appendingPathComponent("networks.json")
    }

    private var keyURL: URL {
        configDir.appendingPathComponent("private.key")
    }

    init() {
        loadConfig()
        if networkItems.isEmpty {
            if let multi = multiConfig, !multi.networks.isEmpty {
                networkItems = multi.networks.map { p in
                    let ip = p.ipv4_cidr.split(separator: "/").first.map(String.init) ?? ""
                    return RemoteNetwork(
                        id: p.network_id,
                        name: (p.network_name?.isEmpty == false ? p.network_name! : p.network_id),
                        dns_suffix: p.dns_suffix,
                        cidr_prefix: p.cidr_prefix ?? "",
                        role: "enrolled",
                        connected: false,
                        selfIp: ip,
                        selfName: p.node_name,
                        peers: []
                    )
                }.sorted { $0.name.lowercased() < $1.name.lowercased() }
            } else if let cfg = config {
                let ip = cfg.ipv4_cidr.split(separator: "/").first.map(String.init) ?? ""
                networkItems = [
                    RemoteNetwork(
                        id: cfg.network_id,
                        name: (cfg.network_name?.isEmpty == false ? cfg.network_name! : cfg.network_id),
                        dns_suffix: cfg.dns_suffix,
                        cidr_prefix: cfg.cidr_prefix ?? "",
                        role: "enrolled",
                        connected: false,
                        selfIp: ip,
                        selfName: cfg.node_name,
                        peers: []
                    )
                ]
            }
        }
        systemTunnelEnabled = FileManager.default.fileExists(atPath: launchDaemonPlist)
        if config != nil {
            if let status = Self.queryDaemonStatus(socketPath: socketPath) {
                isConnected = (status.ok && status.message == "running")
                Task { await refreshStatus() }
            } else if !systemTunnelEnabled {
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.6) { [weak self] in
                    guard let self, !self.systemTunnelEnabled, !self.isDaemonReachable() else { return }
                    self.installAndStartSystemDaemon()
                    if !self.systemTunnelEnabled {
                        self.startDaemon()
                    }
                }
            }
        }
        startPolling()
        Task {
            try? await Task.sleep(nanoseconds: 2_000_000_000)
            await self.checkForUpdates()
        }
        updateTimer = Timer.scheduledTimer(withTimeInterval: 14400, repeats: true) { [weak self] _ in
            Task { @MainActor in
                await self?.checkForUpdates()
            }
        }
    }

    deinit {
        pollTimer?.invalidate()
        updateTimer?.invalidate()
        daemonProcess?.terminate()
    }

    private func isDaemonReachable() -> Bool {
        Self.queryDaemonStatus(socketPath: socketPath) != nil
    }

    private static func shellQuote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    private static func appleScriptStringEscape(_ value: String) -> String {
        value
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
    }

    nonisolated private static func readIpcLine(fd: Int32, maxBytes: Int = 262_144) -> Data? {
        var collected = Data()
        var chunk = [UInt8](repeating: 0, count: 8192)
        while collected.count < maxBytes {
            let n = recv(fd, &chunk, min(chunk.count, maxBytes - collected.count), 0)
            if n <= 0 {
                break
            }
            if let nlIndex = chunk[0..<n].firstIndex(of: 0x0a) {
                collected.append(contentsOf: chunk[0..<nlIndex])
                return collected
            }
            collected.append(contentsOf: chunk[0..<n])
        }
        return collected.isEmpty ? nil : collected
    }

    func installAndStartSystemDaemon() {
        let bin = bundledBinary(named: "wirebeam-daemon")
        let cfgPath = configDir.path
        let plistDict: [String: Any] = [
            "Label": "io.wirebeam.daemon",
            "ProgramArguments": [bin],
            "EnvironmentVariables": [
                "WIREBEAM_CONFIG_DIR": cfgPath,
                "WIREBEAM_SOCKET": socketPath,
            ],
            "RunAtLoad": true,
            "KeepAlive": true,
            "StandardOutPath": "/var/log/wirebeam-daemon.log",
            "StandardErrorPath": "/var/log/wirebeam-daemon.err",
        ]
        let tmpPlist = FileManager.default.temporaryDirectory
            .appendingPathComponent("io.wirebeam.daemon-\(UUID().uuidString).plist")
        do {
            let plistData = try PropertyListSerialization.data(
                fromPropertyList: plistDict,
                format: .xml,
                options: 0
            )
            try plistData.write(to: tmpPlist, options: .atomic)
            chmod(tmpPlist.path, 0o600)
        } catch {
            errorMessage = "Could not prepare LaunchDaemon: \(error.localizedDescription)"
            return
        }
        defer { try? FileManager.default.removeItem(at: tmpPlist) }
        daemonProcess?.terminate()
        daemonProcess = nil
        let qBin = Self.shellQuote(bin)
        let qSock = Self.shellQuote(socketPath)
        let qTmp = Self.shellQuote(tmpPlist.path)
        let qDest = Self.shellQuote(launchDaemonPlist)
        let shellCmd = "pkill -x wirebeam-daemon 2>/dev/null || true; mkdir -p /var/run/wirebeam; chown root:wheel /var/run/wirebeam; chmod 755 /var/run/wirebeam; rm -f \(qSock); if [ -f \(qBin) ]; then chown root:wheel \(qBin) || true; fi; cp \(qTmp) \(qDest); rm -f \(qTmp); chown root:wheel \(qDest); chmod 644 \(qDest); launchctl bootout system/io.wirebeam.daemon 2>/dev/null || true; launchctl bootstrap system \(qDest)"
        let script = "do shell script \"\(Self.appleScriptStringEscape(shellCmd))\" with administrator privileges"
        if let appleScript = NSAppleScript(source: script) {
            var errDict: NSDictionary?
            appleScript.executeAndReturnError(&errDict)
            if let errDict {
                errorMessage = (errDict[NSAppleScript.errorMessage] as? String) ?? "Admin authorization canceled."
                return
            }
            systemTunnelEnabled = true
            isConnected = true
            errorMessage = nil
            Task {
                try? await Task.sleep(nanoseconds: 700_000_000)
                await self.refreshStatus()
            }
        }
    }

    func loadConfig() {
        if let data = try? Data(contentsOf: configURL),
           let decoded = try? JSONDecoder().decode(DeviceConfig.self, from: data) {
            config = decoded
        } else {
            config = nil
        }
        if let data = try? Data(contentsOf: networksURL),
           let decoded = try? JSONDecoder().decode(MultiNetworkConfig.self, from: data) {
            multiConfig = decoded
        } else if let cfg = config {
            multiConfig = MultiNetworkConfig(
                control_url: cfg.control_url,
                user_token: nil,
                networks: [NetworkProfile(config: cfg, enabled: true)]
            )
        } else {
            multiConfig = nil
        }
    }

    func saveMultiConfig(_ multi: MultiNetworkConfig) throws {
        try FileManager.default.createDirectory(at: configDir, withIntermediateDirectories: true)
        let data = try JSONEncoder().encode(multi)
        try data.write(to: networksURL, options: .atomic)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: networksURL.path)
        multiConfig = multi
    }

    func saveConfig(_ cfg: DeviceConfig) throws {
        try FileManager.default.createDirectory(at: configDir, withIntermediateDirectories: true)
        let data = try JSONEncoder().encode(cfg)
        try data.write(to: configURL, options: .atomic)
        chmod(configURL.path, 0o600)
        config = cfg
    }

    private func bundledBinary(named name: String) -> String {
        let bundleName = name == "wirebeam" ? "wirebeam-cli" : name
        if let bundleURL = Bundle.main.executableURL?.deletingLastPathComponent().appendingPathComponent(bundleName),
           FileManager.default.isExecutableFile(atPath: bundleURL.path) {
            return bundleURL.path
        }
        return "/usr/local/bin/\(name)"
    }

    func toggleConnection(_ on: Bool) {
        if on {
            if systemTunnelEnabled {
                Task { await sendIpcCommand("up") }
            } else {
                startDaemon()
            }
        } else {
            if systemTunnelEnabled {
                Task { await sendIpcCommand("down") }
            } else {
                stopDaemon()
            }
        }
    }

    private func sendIpcJson(_ jsonLine: String) async -> IpcResponse? {
        let sock = socketPath
        return await Task.detached(priority: .utility) { () -> IpcResponse? in
            let fd = socket(AF_UNIX, SOCK_STREAM, 0)
            guard fd >= 0 else { return nil }
            defer { close(fd) }
            var addr = sockaddr_un()
            addr.sun_family = sa_family_t(AF_UNIX)
            let bytes = sock.utf8CString
            guard bytes.count <= MemoryLayout.size(ofValue: addr.sun_path) else { return nil }
            withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
                ptr.withMemoryRebound(to: CChar.self, capacity: bytes.count) { dest in
                    for i in 0..<bytes.count { dest[i] = bytes[i] }
                }
            }
            let len = socklen_t(MemoryLayout<sockaddr_un>.size)
            let rc = withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, len) }
            }
            guard rc == 0 else { return nil }
            let req = jsonLine + "\n"
            _ = req.withCString { send(fd, $0, strlen($0), 0) }
            guard let data = Self.readIpcLine(fd: fd) else { return nil }
            return try? JSONDecoder().decode(IpcResponse.self, from: data)
        }.value
    }

    func setExitNode(_ peerIdOrNil: String?) async {
        let payload: [String: Any] = peerIdOrNil.map { ["cmd": "exit_node", "name": $0] } ?? ["cmd": "exit_node"]
        guard let data = try? JSONSerialization.data(withJSONObject: payload),
              let line = String(data: data, encoding: .utf8) else { return }
        if let res = await sendIpcJson(line) {
            if res.ok {
                activeExitNodeId = peerIdOrNil
                errorMessage = nil
                await refreshStatus()
            } else {
                errorMessage = res.message
            }
        }
    }

    private func sendIpcCommand(_ cmd: String) async {
        let sock = socketPath
        let ok = await Task.detached(priority: .utility) { () -> Bool in
            let fd = socket(AF_UNIX, SOCK_STREAM, 0)
            guard fd >= 0 else { return false }
            defer { close(fd) }
            var addr = sockaddr_un()
            addr.sun_family = sa_family_t(AF_UNIX)
            let bytes = sock.utf8CString
            guard bytes.count <= MemoryLayout.size(ofValue: addr.sun_path) else { return false }
            withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
                ptr.withMemoryRebound(to: CChar.self, capacity: bytes.count) { dest in
                    for i in 0..<bytes.count { dest[i] = bytes[i] }
                }
            }
            let len = socklen_t(MemoryLayout<sockaddr_un>.size)
            let rc = withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, len) }
            }
            guard rc == 0 else { return false }
            let req = "{\"cmd\":\"\(cmd)\"}\n"
            _ = req.withCString { send(fd, $0, strlen($0), 0) }
            _ = Self.readIpcLine(fd: fd)
            return true
        }.value
        if ok {
            if cmd == "up" {
                isConnected = true
                try? await Task.sleep(nanoseconds: 500_000_000)
                await refreshStatus()
            } else if cmd == "down" {
                isConnected = false
                peers = []
            }
        }
    }

    func startDaemon() {
        if systemTunnelEnabled {
            Task { await sendIpcCommand("up") }
            return
        }
        guard daemonProcess == nil else {
            isConnected = true
            return
        }
        if isDaemonReachable() {
            isConnected = true
            Task { await refreshStatus() }
            return
        }
        let bin = bundledBinary(named: "wirebeam-daemon")
        guard FileManager.default.isExecutableFile(atPath: bin) else {
            errorMessage = "wirebeam-daemon binary not found."
            isConnected = false
            return
        }
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: bin)
        var env = ProcessInfo.processInfo.environment
        env["WIREBEAM_SOCKET"] = socketPath
        proc.environment = env
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        proc.terminationHandler = { [weak self] _ in
            Task { @MainActor in
                self?.daemonProcess = nil
                self?.isConnected = false
            }
        }
        do {
            try proc.run()
            daemonProcess = proc
            isConnected = true
            errorMessage = nil
            Task { await refreshStatus() }
        } catch {
            errorMessage = "Failed to start daemon: \(error.localizedDescription)"
            isConnected = false
        }
    }

    private func cleanupOrphanedDaemons() {
        guard !systemTunnelEnabled else { return }
        let killer = Process()
        killer.executableURL = URL(fileURLWithPath: "/usr/bin/pkill")
        killer.arguments = ["-x", "wirebeam-daemon"]
        killer.standardOutput = FileHandle.nullDevice
        killer.standardError = FileHandle.nullDevice
        do {
            try killer.run()
            killer.waitUntilExit()
        } catch {
            // Ignore if pkill cannot be invoked or no matching process exists.
        }
        try? FileManager.default.removeItem(atPath: socketPath)
    }

    func stopDaemon() {
        daemonProcess?.terminate()
        daemonProcess = nil
        cleanupOrphanedDaemons()
        isConnected = false
    }

    func signOut() {
        if systemTunnelEnabled {
            Task { await sendIpcCommand("down") }
        }
        stopDaemon()
        try? FileManager.default.removeItem(at: configURL)
        try? FileManager.default.removeItem(at: networksURL)
        config = nil
        multiConfig = nil
        networkItems = []
        peers = []
        errorMessage = nil
    }

    func copyText(_ text: String, label: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        copiedLabel = label
        Task {
            try? await Task.sleep(nanoseconds: 1_500_000_000)
            if self.copiedLabel == label {
                self.copiedLabel = nil
            }
        }
    }

    func openConsole() {
        if let url = URL(string: controlBase) {
            NSWorkspace.shared.open(url)
        }
    }

    private func currentTargetKey() -> String {
        #if arch(arm64)
        return "aarch64-apple-darwin"
        #else
        return "x86_64-apple-darwin"
        #endif
    }

    private func parseSemverTriplet(_ v: String) -> (Int, Int, Int)? {
        var s = v.trimmingCharacters(in: .whitespacesAndNewlines)
        while s.hasPrefix("v") || s.hasPrefix("V") {
            s.removeFirst()
        }
        let core = s.split(whereSeparator: { $0 == "-" || $0 == "+" }).first.map(String.init) ?? s
        let parts = core.split(separator: ".")
        guard parts.count >= 2, parts.count <= 3,
              let major = Int(parts[0]),
              let minor = Int(parts[1]) else {
            return nil
        }
        let patch = parts.count == 3 ? (Int(parts[2]) ?? -1) : 0
        guard patch >= 0 else { return nil }
        return (major, minor, patch)
    }

    private func isNewerVersion(_ current: String, _ candidate: String) -> Bool {
        guard let cur = parseSemverTriplet(current),
              let cand = parseSemverTriplet(candidate) else {
            return false
        }
        return cand > cur
    }

    func checkForUpdates(manual: Bool = false) async {
        guard let url = URL(string: "\(releasesBase)/latest.json") else { return }
        isCheckingUpdates = true
        defer { isCheckingUpdates = false }
        if manual {
            updateStatus = nil
        }
        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData)
        req.timeoutInterval = 15
        do {
            let (data, resp) = try await URLSession.shared.data(for: req)
            guard let http = resp as? HTTPURLResponse, http.statusCode == 200 else {
                isUpToDate = false
                if manual {
                    updateStatus = "Could not check for updates."
                    clearUpdateStatusSoon()
                }
                return
            }
            let manifest = try JSONDecoder().decode(ReleaseManifest.self, from: data)
            let hasTarget = manifest.targets[currentTargetKey()] != nil
            #if WIREBEAM_DEV
            let updateNeeded = hasTarget && (isNewerVersion(currentVersion, manifest.version) || (manifest.version == currentVersion && manifest.build != currentBuild))
            #else
            let updateNeeded = hasTarget && isNewerVersion(currentVersion, manifest.version)
            #endif
            if updateNeeded {
                isUpToDate = false
                availableUpdate = manifest
                updateStatus = nil

                let seenKey = "wb_update_first_seen_\(manifest.version)_\(manifest.build)"
                let now = Date()
                let firstSeen: Date
                if let stored = UserDefaults.standard.object(forKey: seenKey) as? Date {
                    firstSeen = stored
                } else {
                    UserDefaults.standard.set(now, forKey: seenKey)
                    firstSeen = now
                }
                let iso = ISO8601DateFormatter()
                let publishedDate = manifest.published_at.flatMap { iso.date(from: $0) }
                let anchor = publishedDate.map { min($0, firstSeen) } ?? firstSeen
                let graceHours = max(1, manifest.force_after_hours ?? 24)
                let deadline = anchor.addingTimeInterval(TimeInterval(graceHours * 3600))
                if now >= deadline {
                    autoUpdateCountdown = "Installing required update..."
                    if !isUpdating {
                        await installUpdate()
                    }
                } else {
                    let hoursLeft = max(1, Int(ceil(deadline.timeIntervalSince(now) / 3600)))
                    autoUpdateCountdown = "Auto-updates in \(hoursLeft)h"
                }
            } else {
                availableUpdate = nil
                autoUpdateCountdown = nil
                isUpToDate = true
                updateStatus = nil
            }
        } catch {
            isUpToDate = false
            if manual {
                updateStatus = "Update check failed."
                clearUpdateStatusSoon()
            }
        }
    }

    private func clearUpdateStatusSoon() {
        Task {
            try? await Task.sleep(nanoseconds: 3_000_000_000)
            if !self.isUpdating && self.availableUpdate == nil {
                self.updateStatus = nil
            }
        }
    }

    func installUpdate() async {
        guard let manifest = availableUpdate,
              let target = manifest.targets[currentTargetKey()],
              let downloadURL = URL(string: target.url),
              downloadURL.scheme?.lowercased() == "https" else {
            errorMessage = "No compatible HTTPS update package found."
            return
        }
        isUpdating = true
        errorMessage = nil
        updateStatus = "Downloading..."
        defer { isUpdating = false }

        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("wb-update-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        do {
            var req = URLRequest(url: downloadURL, cachePolicy: .reloadIgnoringLocalCacheData)
            req.timeoutInterval = 120
            let (data, resp) = try await URLSession.shared.data(for: req)
            guard let http = resp as? HTTPURLResponse, http.statusCode == 200 else {
                throw NSError(domain: "Wirebeam", code: 10, userInfo: [NSLocalizedDescriptionKey: "Failed to download update."])
            }
            let digest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
            guard digest.lowercased() == target.sha256.lowercased() else {
                throw NSError(domain: "Wirebeam", code: 11, userInfo: [NSLocalizedDescriptionKey: "Update checksum mismatch. Aborting."])
            }

            // CL-04: Prefer Info.plist bundled key unless WIREBEAM_ALLOW_CUSTOM_PUBKEY=1; fail closed if missing.
            let allowCustomPubkey = ["1", "true", "TRUE"].contains(ProcessInfo.processInfo.environment["WIREBEAM_ALLOW_CUSTOM_PUBKEY"] ?? "")
            let allowUnsigned = ["1", "true", "TRUE"].contains(ProcessInfo.processInfo.environment["WIREBEAM_ALLOW_UNSIGNED_UPDATES"] ?? "")
            let bundledKey = (Bundle.main.infoDictionary?["WirebeamReleasePubkey"] as? String)?
                .trimmingCharacters(in: .whitespacesAndNewlines)
            let envKey = ProcessInfo.processInfo.environment["WIREBEAM_RELEASE_PUBKEY"]?
                .trimmingCharacters(in: .whitespacesAndNewlines)
            let resolvedPubkey: String?
            if allowCustomPubkey {
                resolvedPubkey = (envKey?.isEmpty == false ? envKey : nil) ?? (bundledKey?.isEmpty == false ? bundledKey : nil)
            } else {
                resolvedPubkey = (bundledKey?.isEmpty == false ? bundledKey : nil) ?? (envKey?.isEmpty == false ? envKey : nil)
            }
            if let pubkeyB64 = resolvedPubkey {
                // QR-13: fall back to manifest.sig when target.sig is absent.
                guard let sigB64 = target.sig ?? manifest.sig,
                      let pubData = Data(base64Encoded: pubkeyB64),
                      let sigData = Data(base64Encoded: sigB64.trimmingCharacters(in: .whitespacesAndNewlines)),
                      let pubKey = try? Curve25519.Signing.PublicKey(rawRepresentation: pubData) else {
                    throw NSError(domain: "Wirebeam", code: 14, userInfo: [NSLocalizedDescriptionKey: "Update missing valid Ed25519 signature."])
                }
                let signedMsg = Data("\(manifest.version):\(manifest.build):\(currentTargetKey()):\(target.sha256)".utf8)
                guard pubKey.isValidSignature(sigData, for: signedMsg) else {
                    throw NSError(domain: "Wirebeam", code: 15, userInfo: [NSLocalizedDescriptionKey: "Update Ed25519 signature verification failed."])
                }
            } else if !allowUnsigned {
                throw NSError(domain: "Wirebeam", code: 16, userInfo: [NSLocalizedDescriptionKey: "Release Ed25519 public key is not configured; refusing unverified update."])
            }

            try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
            let tarURL = tmpDir.appendingPathComponent("update.tar.gz")
            try data.write(to: tarURL, options: .atomic)

            // CL-11 / CL-05: inspect tar entries before extracting (no symlinks/hardlinks/devices/.. /abs paths).
            let tvProc = Process()
            tvProc.executableURL = URL(fileURLWithPath: "/usr/bin/tar")
            tvProc.arguments = ["-tvzf", tarURL.path]
            let tvPipe = Pipe()
            tvProc.standardOutput = tvPipe
            tvProc.standardError = FileHandle.nullDevice
            try tvProc.run()
            tvProc.waitUntilExit()
            guard tvProc.terminationStatus == 0 else {
                throw NSError(domain: "Wirebeam", code: 12, userInfo: [NSLocalizedDescriptionKey: "Could not inspect update archive entry types."])
            }
            let tvOut = String(data: tvPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
            for line in tvOut.split(separator: "\n") {
                let t = line.trimmingCharacters(in: .whitespaces)
                if t.isEmpty { continue }
                let first = t.first
                if (first != "-" && first != "d") || t.contains(" -> ") || t.contains(" link to ") {
                    throw NSError(domain: "Wirebeam", code: 16, userInfo: [NSLocalizedDescriptionKey: "Unsafe archive entry rejected."])
                }
            }

            let tzProc = Process()
            tzProc.executableURL = URL(fileURLWithPath: "/usr/bin/tar")
            tzProc.arguments = ["-tzf", tarURL.path]
            let tzPipe = Pipe()
            tzProc.standardOutput = tzPipe
            tzProc.standardError = FileHandle.nullDevice
            try tzProc.run()
            tzProc.waitUntilExit()
            guard tzProc.terminationStatus == 0 else {
                throw NSError(domain: "Wirebeam", code: 12, userInfo: [NSLocalizedDescriptionKey: "Could not list update archive entries."])
            }
            let tzOut = String(data: tzPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
            for line in tzOut.split(separator: "\n") {
                let t = line.trimmingCharacters(in: .whitespaces)
                if t.isEmpty || t.hasPrefix("/") || t.hasPrefix("\\") || t.split(whereSeparator: { $0 == "/" || $0 == "\\" }).contains("..") {
                    throw NSError(domain: "Wirebeam", code: 16, userInfo: [NSLocalizedDescriptionKey: "Unsafe archive path rejected."])
                }
            }

            let tarProc = Process()
            tarProc.executableURL = URL(fileURLWithPath: "/usr/bin/tar")
            tarProc.arguments = ["-xzf", tarURL.path, "-C", tmpDir.path]
            try tarProc.run()
            tarProc.waitUntilExit()
            guard tarProc.terminationStatus == 0 else {
                throw NSError(domain: "Wirebeam", code: 12, userInfo: [NSLocalizedDescriptionKey: "Could not extract update archive."])
            }

            let extractedApp = tmpDir.appendingPathComponent("Wirebeam.app")
            let extractedBin = extractedApp.appendingPathComponent("Contents/MacOS/Wirebeam")
            guard FileManager.default.isExecutableFile(atPath: extractedBin.path) else {
                throw NSError(domain: "Wirebeam", code: 13, userInfo: [NSLocalizedDescriptionKey: "Update package is missing Wirebeam.app."])
            }

            updateStatus = "Installing..."
            let fm = FileManager.default
            let destApp = Bundle.main.bundleURL.pathExtension == "app"
                ? Bundle.main.bundleURL
                : URL(fileURLWithPath: "/Applications/Wirebeam.app")
            let parentDir = destApp.deletingLastPathComponent()
            let stagedApp = parentDir.appendingPathComponent(".Wirebeam.app.new-\(UUID().uuidString)")
            let backupApp = parentDir.appendingPathComponent(".Wirebeam.app.old-\(UUID().uuidString)")
            try fm.copyItem(at: extractedApp, to: stagedApp)
            var movedOld = false
            do {
                if fm.fileExists(atPath: destApp.path) {
                    try fm.moveItem(at: destApp, to: backupApp)
                    movedOld = true
                }
                try fm.moveItem(at: stagedApp, to: destApp)
                if movedOld {
                    try? fm.removeItem(at: backupApp)
                }
            } catch {
                try? fm.removeItem(at: stagedApp)
                if movedOld && !fm.fileExists(atPath: destApp.path) {
                    try? fm.moveItem(at: backupApp, to: destApp)
                }
                throw error
            }

            if systemTunnelEnabled {
                await sendIpcCommand("restart")
            }

            let relaunch = Process()
            relaunch.executableURL = URL(fileURLWithPath: "/bin/sh")
            relaunch.arguments = ["-c", "sleep 0.6; open -n \(Self.shellQuote(destApp.path))"]
            try? relaunch.run()
            NSApplication.shared.terminate(nil)
        } catch {
            errorMessage = error.localizedDescription
            updateStatus = nil
        }
    }

    private func sanitizedHostname() -> String {
        let raw = Host.current().localizedName ?? "mac"
        let lowered = raw.lowercased()
        var out = ""
        for scalar in lowered.unicodeScalars {
            if CharacterSet.alphanumerics.contains(scalar) && scalar.isASCII {
                out.append(Character(scalar))
            } else if !out.hasSuffix("-") {
                out.append("-")
            }
        }
        let trimmed = out.trimmingCharacters(in: CharacterSet(charactersIn: "-"))
        return trimmed.isEmpty ? "macbook" : String(trimmed.prefix(32))
    }

    private func ensurePublicKey() -> String? {
        let cli = bundledBinary(named: "wirebeam")
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: cli)
        proc.arguments = ["pubkey"]
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = FileHandle.nullDevice
        do {
            try proc.run()
            proc.waitUntilExit()
            guard proc.terminationStatus == 0 else { return nil }
            let output = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
            let trimmed = output.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed.isEmpty ? nil : trimmed
        } catch {
            return nil
        }
    }

    func sendSignInCode() async {
        let email = emailInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !email.isEmpty else {
            errorMessage = "Enter your email address."
            return
        }
        UserDefaults.standard.set(email, forKey: "wirebeam.lastEmail")
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            let res = try await postJSON(
                url: "\(controlBase)/v1/auth/magic-link",
                body: ["email": email]
            )
            if (res["ok"] as? Bool) == true {
                awaitingCode = true
                codeInput = ""
            } else {
                errorMessage = (res["error"] as? String) ?? "Could not send sign-in code."
            }
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func verifyCodeAndConnect() async {
        let email = emailInput.trimmingCharacters(in: .whitespacesAndNewlines)
        let code = codeInput.filter(\.isNumber)
        guard code.count == 6 else {
            errorMessage = "Enter the 6-digit code from your email."
            return
        }
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            guard let pubKey = ensurePublicKey() else {
                throw NSError(domain: "Wirebeam", code: 1, userInfo: [NSLocalizedDescriptionKey: "Could not generate local WireGuard keypair."])
            }

            // 1. Verify emailed 6-digit code
            let loginJSON = try await postJSON(
                url: "\(controlBase)/v1/auth/verify",
                body: ["email": email, "code": code]
            )
            guard let userToken = loginJSON["token"] as? String else {
                let err = (loginJSON["error"] as? String) ?? "Invalid or expired code."
                throw NSError(domain: "Wirebeam", code: 2, userInfo: [NSLocalizedDescriptionKey: err])
            }
            awaitingCode = false

            // 2. Fetch or create default network
            let netsJSON = try await getJSON(url: "\(controlBase)/v1/networks", bearer: userToken)
            let existing = (netsJSON["networks"] as? [[String: Any]]) ?? []
            let netObj: [String: Any]
            if let first = existing.first {
                netObj = first
            } else {
                let created = try await postJSON(
                    url: "\(controlBase)/v1/networks",
                    body: ["name": "personal"],
                    bearer: userToken
                )
                guard let n = created["network"] as? [String: Any] else {
                    throw NSError(domain: "Wirebeam", code: 3, userInfo: [NSLocalizedDescriptionKey: "Could not create network."])
                }
                netObj = n
            }

            let netId = (netObj["id"] as? String) ?? ""
            let netName = (netObj["name"] as? String) ?? ""
            let netCidr = netObj["cidr_prefix"] as? String
            let dnsSuffix = (netObj["dns_suffix"] as? String) ?? "wirebeam.io"

            // 3. Register this Mac (append short suffix if hostname already exists)
            let baseName = sanitizedHostname()
            let regJSON = try await postJSON(
                url: "\(controlBase)/v1/networks/\(netId)/nodes",
                body: [
                    "name": "\(baseName)-\(Int.random(in: 100...999))",
                    "wg_public_key": pubKey,
                    "os": "macos",
                    "client_version": currentVersion
                ],
                bearer: userToken
            )
            guard let nodeObj = regJSON["node"] as? [String: Any],
                  let deviceToken = regJSON["device_token"] as? String,
                  let nodeId = nodeObj["id"] as? String,
                  let nodeName = nodeObj["name"] as? String,
                  let ipv4 = nodeObj["ipv4_cidr"] as? String else {
                let err = (regJSON["error"] as? String) ?? "Could not register device."
                throw NSError(domain: "Wirebeam", code: 4, userInfo: [NSLocalizedDescriptionKey: err])
            }

            // 4. Auto-approve this device for frictionless personal sign-in
            _ = try? await patchJSON(
                url: "\(controlBase)/v1/networks/\(netId)/nodes/\(nodeId)",
                body: ["approved": true],
                bearer: userToken
            )

            let cfg = DeviceConfig(
                control_url: controlBase,
                network_id: netId,
                network_name: netName,
                cidr_prefix: netCidr,
                node_id: nodeId,
                node_name: nodeName,
                dns_suffix: dnsSuffix,
                ipv4_cidr: ipv4,
                device_token: deviceToken,
                public_key: pubKey,
                private_key_path: keyURL.path
            )
            try saveConfig(cfg)
            var multi = multiConfig ?? MultiNetworkConfig(control_url: controlBase, user_token: userToken, networks: [])
            multi.control_url = controlBase
            multi.user_token = userToken
            multi.networks.removeAll { $0.network_id == cfg.network_id }
            multi.networks.append(NetworkProfile(config: cfg, enabled: true))
            try saveMultiConfig(multi)
            lastRemoteFetch = .distantPast
            stopDaemon()
            if !systemTunnelEnabled {
                installAndStartSystemDaemon()
            }
            if systemTunnelEnabled {
                await sendIpcCommand("up")
            } else {
                startDaemon()
            }
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func connectWithSetupKey() async {
        let rawKey = authKeyInput.trimmingCharacters(in: .whitespacesAndNewlines)
        let netId = networkIdInput.trimmingCharacters(in: .whitespacesAndNewlines)
        let isJoinToken = rawKey.hasPrefix("wb_join_")
        guard isJoinToken || (!netId.isEmpty && !rawKey.isEmpty) else {
            errorMessage = "Paste a wb_join_... token, or enter both Network ID and Setup Key."
            return
        }
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        let cli = bundledBinary(named: "wirebeam")
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: cli)
        if isJoinToken {
            proc.arguments = [
                "login",
                "--key", rawKey,
                "--name", sanitizedHostname()
            ]
        } else {
            proc.arguments = [
                "login",
                "--control-plane", controlBase,
                "--network", netId,
                "--auth-key", rawKey,
                "--name", sanitizedHostname()
            ]
        }
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = pipe
        do {
            try proc.run()
            proc.waitUntilExit()
            if proc.terminationStatus == 0 {
                loadConfig()
                stopDaemon()
                if !systemTunnelEnabled {
                    installAndStartSystemDaemon()
                }
                if systemTunnelEnabled {
                    await sendIpcCommand("up")
                } else {
                    startDaemon()
                }
            } else {
                let out = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? "Setup failed."
                errorMessage = out.trimmingCharacters(in: .whitespacesAndNewlines)
            }
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func startPolling() {
        pollTimer = Timer.scheduledTimer(withTimeInterval: 3.0, repeats: true) { [weak self] _ in
            Task { @MainActor in
                await self?.refreshStatus()
            }
        }
    }

    func refreshStatus() async {
        let sock = socketPath
        let result: IpcResponse? = await Task.detached(priority: .utility) {
            Self.queryDaemonStatus(socketPath: sock)
        }.value

        var connectedIds = Set<String>()
        var localEntries: [RemoteNetwork] = []
        if let res = result, res.ok {
            let active = (res.message == "running")
            isConnected = active
            if let nets = res.networks, !nets.isEmpty {
                for n in nets {
                    if n.connected { connectedIds.insert(n.network_id) }
                    let nSelfIp = n.state?.self_ipv4.split(separator: "/").first.map(String.init) ?? ""
                    let nSelfName = n.state?.self_name ?? config?.node_name ?? ""
                    let nPeers = n.connected ? (n.state?.peers ?? []) : []
                    localEntries.append(RemoteNetwork(
                        id: n.network_id,
                        name: n.network_name,
                        dns_suffix: n.dns_suffix,
                        cidr_prefix: n.cidr_prefix ?? "",
                        role: "enrolled",
                        connected: n.connected,
                        selfIp: nSelfIp,
                        selfName: nSelfName,
                        peers: nPeers
                    ))
                }
            } else if active, let cfg = config, let st = res.state {
                // Backwards compatibility with an older daemon binary that omits `networks`.
                connectedIds.insert(cfg.network_id)
                let fallbackName: String
                if let liveName = st.network_name, !liveName.isEmpty {
                    fallbackName = liveName
                } else if let savedName = cfg.network_name, !savedName.isEmpty {
                    fallbackName = savedName
                } else {
                    fallbackName = st.dns_suffix.split(separator: ".").first.map(String.init) ?? cfg.network_id
                }
                let nSelfIp = st.self_ipv4.split(separator: "/").first.map(String.init) ?? ""
                localEntries.append(RemoteNetwork(
                    id: cfg.network_id,
                    name: fallbackName,
                    dns_suffix: st.dns_suffix.isEmpty ? cfg.dns_suffix : st.dns_suffix,
                    cidr_prefix: cfg.cidr_prefix ?? "",
                    role: "enrolled",
                    connected: true,
                    selfIp: nSelfIp,
                    selfName: st.self_name ?? cfg.node_name,
                    peers: st.peers
                ))
            }
            if active, let st = res.state {
                // Aggregate peers across all connected networks (deduplicated by peer.id).
                var aggregated: [DisplayPeer] = []
                var seenIds = Set<String>()
                if let nets = res.networks, !nets.isEmpty {
                    for n in nets where n.connected {
                        guard let nState = n.state else { continue }
                        for p in nState.peers where !seenIds.contains(p.id) {
                            seenIds.insert(p.id)
                            aggregated.append(DisplayPeer(peer: p, networkName: n.network_name))
                        }
                    }
                }
                if aggregated.isEmpty && !st.peers.isEmpty {
                    let fallbackNetName = st.network_name ?? config?.network_name ?? ""
                    for p in st.peers where !seenIds.contains(p.id) {
                        seenIds.insert(p.id)
                        aggregated.append(DisplayPeer(peer: p, networkName: fallbackNetName))
                    }
                }
                displayPeers = aggregated
                peers = aggregated.map(\.peer)
                activeExitNodeId = st.active_exit_node
                liveDnsSuffix = st.dns_suffix.isEmpty ? nil : st.dns_suffix
                let selfIpStr = st.self_ipv4.split(separator: "/").first.map(String.init) ?? ""
                liveSelfIp = selfIpStr.isEmpty ? nil : selfIpStr
            } else {
                displayPeers = []
                peers = []
                activeExitNodeId = nil
                liveDnsSuffix = nil
                liveSelfIp = nil
            }
        } else {
            isConnected = false
            liveDnsSuffix = nil
            liveSelfIp = nil
        }

        if let multi = multiConfig {
            for p in multi.networks where !localEntries.contains(where: { $0.id == p.network_id }) {
                localEntries.append(RemoteNetwork(
                    id: p.network_id,
                    name: p.network_name ?? p.network_id,
                    dns_suffix: p.dns_suffix,
                    cidr_prefix: p.cidr_prefix ?? "",
                    role: "enrolled",
                    connected: connectedIds.contains(p.network_id)
                ))
            }
            if let utok = multi.user_token, !utok.isEmpty, Date().timeIntervalSince(lastRemoteFetch) > 30 {
                lastRemoteFetch = Date()
                let base = multi.control_url.isEmpty ? controlBase : multi.control_url
                if let json = try? await getJSON(url: "\(base)/v1/networks", bearer: utok),
                   let list = json["networks"] as? [[String: Any]] {
                    var merged: [RemoteNetwork] = []
                    for obj in list {
                        guard let id = obj["id"] as? String else { continue }
                        let local = localEntries.first(where: { $0.id == id })
                        merged.append(RemoteNetwork(
                            id: id,
                            name: (obj["name"] as? String) ?? id,
                            dns_suffix: (obj["dns_suffix"] as? String) ?? "",
                            cidr_prefix: (obj["cidr_prefix"] as? String) ?? "",
                            role: (obj["role"] as? String) ?? "member",
                            connected: connectedIds.contains(id),
                            selfIp: local?.selfIp ?? "",
                            selfName: local?.selfName ?? "",
                            peers: local?.peers ?? []
                        ))
                    }
                    for local in localEntries where !merged.contains(where: { $0.id == local.id }) {
                        merged.append(local)
                    }
                    networkItems = merged.sorted { $0.name.lowercased() < $1.name.lowercased() }
                    return
                }
            }
        }

        // Always sync live name / DNS suffix / CIDR / connected state from localEntries.
        if networkItems.isEmpty {
            networkItems = localEntries.sorted { $0.name.lowercased() < $1.name.lowercased() }
        } else {
            var updated = networkItems.map { item -> RemoteNetwork in
                var copy = item
                copy.connected = connectedIds.contains(item.id)
                if let local = localEntries.first(where: { $0.id == item.id }) {
                    let isConn = connectedIds.contains(item.id)
                    let nextIp = local.selfIp.isEmpty ? (isConn ? item.selfIp : "") : local.selfIp
                    let nextName = local.selfName.isEmpty ? item.selfName : local.selfName
                    let nextPeers = isConn ? local.peers : []
                    if !local.name.isEmpty && local.name != item.id {
                        copy = RemoteNetwork(
                            id: item.id,
                            name: local.name,
                            dns_suffix: local.dns_suffix.isEmpty ? item.dns_suffix : local.dns_suffix,
                            cidr_prefix: local.cidr_prefix.isEmpty ? item.cidr_prefix : local.cidr_prefix,
                            role: item.role,
                            connected: isConn,
                            selfIp: nextIp,
                            selfName: nextName,
                            peers: nextPeers
                        )
                    } else if !local.dns_suffix.isEmpty {
                        copy = RemoteNetwork(
                            id: item.id,
                            name: item.name,
                            dns_suffix: local.dns_suffix,
                            cidr_prefix: local.cidr_prefix.isEmpty ? item.cidr_prefix : local.cidr_prefix,
                            role: item.role,
                            connected: isConn,
                            selfIp: nextIp,
                            selfName: nextName,
                            peers: nextPeers
                        )
                    } else {
                        copy.selfIp = nextIp
                        copy.selfName = nextName
                        copy.peers = nextPeers
                    }
                } else {
                    copy.selfIp = ""
                    copy.peers = []
                }
                return copy
            }
            for local in localEntries where !updated.contains(where: { $0.id == local.id }) {
                updated.append(local)
            }
            networkItems = updated.sorted { $0.name.lowercased() < $1.name.lowercased() }
        }
    }

    func toggleNetwork(_ net: RemoteNetwork) async {
        togglingNetworkId = net.id
        errorMessage = nil
        defer { togglingNetworkId = nil }

        // Reload networks.json from disk first so we never clobber daemon-saved enabled flags.
        loadConfig()

        if net.connected {
            if var multi = multiConfig, let idx = multi.networks.firstIndex(where: { $0.network_id == net.id }) {
                multi.networks[idx].enabled = false
                try? saveMultiConfig(multi)
            }
            let payload: [String: String] = ["cmd": "disconnect_network", "network_id": net.id]
            if let data = try? JSONSerialization.data(withJSONObject: payload),
               let line = String(data: data, encoding: .utf8) {
                _ = await sendIpcJson(line)
            }
            await refreshStatus()
            return
        }

        // Auto-enroll on first connect if we have a saved user token.
        var multi = multiConfig ?? MultiNetworkConfig(control_url: controlBase, user_token: nil, networks: [])
        if let idx = multi.networks.firstIndex(where: { $0.network_id == net.id }) {
            multi.networks[idx].enabled = true
            try? saveMultiConfig(multi)
        } else {
            guard let utok = multi.user_token, !utok.isEmpty else {
                errorMessage = "Sign in with email to auto-join additional networks."
                return
            }
            guard let pubKey = ensurePublicKey() else {
                errorMessage = "Could not load local WireGuard keypair."
                return
            }
            let base = multi.control_url.isEmpty ? controlBase : multi.control_url
            do {
                let regJSON = try await postJSON(
                    url: "\(base)/v1/networks/\(net.id)/nodes",
                    body: [
                        "name": "\(sanitizedHostname())-\(Int.random(in: 100...999))",
                        "wg_public_key": pubKey,
                        "os": "macos",
                        "client_version": currentVersion
                    ],
                    bearer: utok
                )
                guard let nodeObj = regJSON["node"] as? [String: Any],
                      let deviceToken = regJSON["device_token"] as? String,
                      let nodeId = nodeObj["id"] as? String,
                      let nodeName = nodeObj["name"] as? String,
                      let ipv4 = nodeObj["ipv4_cidr"] as? String else {
                    errorMessage = (regJSON["error"] as? String) ?? "Could not join \(net.name)."
                    return
                }
                _ = try? await patchJSON(
                    url: "\(base)/v1/networks/\(net.id)/nodes/\(nodeId)",
                    body: ["approved": true],
                    bearer: utok
                )
                let newCfg = DeviceConfig(
                    control_url: base,
                    network_id: net.id,
                    network_name: net.name,
                    cidr_prefix: net.cidr_prefix.isEmpty ? nil : net.cidr_prefix,
                    node_id: nodeId,
                    node_name: nodeName,
                    dns_suffix: (regJSON["dns_suffix"] as? String) ?? net.dns_suffix,
                    ipv4_cidr: ipv4,
                    device_token: deviceToken,
                    public_key: pubKey,
                    private_key_path: keyURL.path
                )
                multi.networks.append(NetworkProfile(config: newCfg, enabled: true))
                try saveMultiConfig(multi)
            } catch {
                errorMessage = error.localizedDescription
                return
            }
        }

        let payload: [String: String] = ["cmd": "connect_network", "network_id": net.id]
        if let data = try? JSONSerialization.data(withJSONObject: payload),
           let line = String(data: data, encoding: .utf8) {
            if let res = await sendIpcJson(line), !res.ok {
                errorMessage = res.message
            }
        }
        await refreshStatus()
    }

    nonisolated private static func queryDaemonStatus(socketPath: String) -> IpcResponse? {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        defer { close(fd) }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = socketPath.utf8CString
        guard bytes.count <= MemoryLayout.size(ofValue: addr.sun_path) else { return nil }
        withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: bytes.count) { dest in
                for i in 0..<bytes.count { dest[i] = bytes[i] }
            }
        }

        let len = socklen_t(MemoryLayout<sockaddr_un>.size)
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, len)
            }
        }
        guard rc == 0 else { return nil }

        let req = "{\"cmd\":\"status\"}\n"
        _ = req.withCString { send(fd, $0, strlen($0), 0) }

        guard let data = readIpcLine(fd: fd) else { return nil }
        return try? JSONDecoder().decode(IpcResponse.self, from: data)
    }

    private func getJSON(url: String, bearer: String) async throws -> [String: Any] {
        var req = URLRequest(url: URL(string: url)!)
        req.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
        let (data, _) = try await URLSession.shared.data(for: req)
        return (try? JSONSerialization.jsonObject(with: data) as? [String: Any]) ?? [:]
    }

    private func postJSON(url: String, body: [String: Any], bearer: String? = nil) async throws -> [String: Any] {
        var req = URLRequest(url: URL(string: url)!)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let bearer { req.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization") }
        req.httpBody = try JSONSerialization.data(withJSONObject: body)
        let (data, _) = try await URLSession.shared.data(for: req)
        return (try? JSONSerialization.jsonObject(with: data) as? [String: Any]) ?? [:]
    }

    private func patchJSON(url: String, body: [String: Any], bearer: String) async throws -> [String: Any] {
        var req = URLRequest(url: URL(string: url)!)
        req.httpMethod = "PATCH"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
        req.httpBody = try JSONSerialization.data(withJSONObject: body)
        let (data, _) = try await URLSession.shared.data(for: req)
        return (try? JSONSerialization.jsonObject(with: data) as? [String: Any]) ?? [:]
    }
}

// MARK: - SwiftUI Popover View

private struct NetworksListHeightKey: PreferenceKey {
    static var defaultValue: CGFloat = 0
    static func reduce(value: inout CGFloat, nextValue: () -> CGFloat) {
        value = max(value, nextValue())
    }
}

struct MenuBarContentView: View {
    @ObservedObject var model: WirebeamModel
    var onQuit: () -> Void
    @State private var networksListHeight: CGFloat = 0

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            // Header
            HStack {
                HStack(spacing: 8) {
                    RoundedRectangle(cornerRadius: 6)
                        .fill(Color.primary)
                        .frame(width: 24, height: 24)
                        .overlay(
                            Text("W")
                                .font(.system(size: 13, weight: .bold))
                                .foregroundColor(Color(nsColor: .windowBackgroundColor))
                        )
                    VStack(alignment: .leading, spacing: 1) {
                        Text(model.appDisplayName)
                            .font(.system(size: 14, weight: .semibold))
                        Text(model.isConnected ? "Connected" : "Disconnected")
                            .font(.system(size: 11))
                            .foregroundColor(model.isConnected ? .green : .secondary)
                    }
                }
                Spacer()
                HStack(spacing: 4) {
                    Button {
                        Task { await model.checkForUpdates(manual: true) }
                    } label: {
                        Text("v\(model.currentVersion)")
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundColor(.secondary)
                    }
                    .buttonStyle(.borderless)
                    .disabled(model.isCheckingUpdates || model.isUpdating)
                    .help("Check for updates")

                    if model.isCheckingUpdates {
                        ProgressView()
                            .controlSize(.mini)
                            .scaleEffect(0.75)
                            .frame(width: 12, height: 12)
                            .help("Checking for updates…")
                    } else if let update = model.availableUpdate {
                        Button {
                            Task { await model.installUpdate() }
                        } label: {
                            Image(systemName: "arrow.up.circle.fill")
                                .font(.system(size: 12))
                                .foregroundColor(.accentColor)
                        }
                        .buttonStyle(.borderless)
                        .disabled(model.isUpdating)
                        .help("Update available: v\(update.version)")
                    } else if model.isUpToDate {
                        Image(systemName: "checkmark.circle.fill")
                            .font(.system(size: 12))
                            .foregroundColor(.green)
                            .help("Up to date")
                    }
                }
                Spacer()
                if model.config != nil {
                    Toggle("", isOn: Binding(
                        get: { model.isConnected },
                        set: { model.toggleConnection($0) }
                    ))
                    .toggleStyle(.switch)
                    .labelsHidden()
                }
            }

            Divider()

            if let update = model.availableUpdate {
                HStack(spacing: 10) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Update available")
                            .font(.system(size: 12, weight: .semibold))
                        Text("v\(update.version) · \(update.build)")
                            .font(.system(size: 10.5, design: .monospaced))
                            .foregroundColor(.secondary)
                        if let countdown = model.autoUpdateCountdown {
                            Text(countdown)
                                .font(.system(size: 10))
                                .foregroundColor(.secondary)
                        }
                    }
                    Spacer()
                    Button {
                        Task { await model.installUpdate() }
                    } label: {
                        Text(model.isUpdating ? (model.updateStatus ?? "Updating...") : "Update Now")
                            .font(.system(size: 11.5, weight: .semibold))
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(model.isUpdating)
                }
                .padding(10)
                .background(
                    RoundedRectangle(cornerRadius: 8)
                        .fill(Color.accentColor.opacity(0.12))
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 8)
                        .stroke(Color.accentColor.opacity(0.35), lineWidth: 1)
                )
            } else if let status = model.updateStatus {
                Text(status)
                    .font(.system(size: 11))
                    .foregroundColor(.secondary)
            }

            if let cfg = model.config {
                if !model.systemTunnelEnabled {
                    Button {
                        model.installAndStartSystemDaemon()
                    } label: {
                        HStack {
                            Spacer()
                            Text("Enable System Tunnel (1-Click)")
                            Spacer()
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                }

                // Grouped per-network cards (each containing This Mac + that network's peers)
                VStack(alignment: .leading, spacing: 8) {
                    Text("NETWORKS (\(model.networkItems.filter(\.connected).count)/\(model.networkItems.count))")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundColor(.secondary)
                    ScrollView {
                        VStack(spacing: 10) {
                            ForEach(model.networkItems) { net in
                                VStack(alignment: .leading, spacing: 7) {
                                    // Card header
                                    HStack(spacing: 7) {
                                        Circle()
                                            .fill(net.connected ? Color.green : Color.gray.opacity(0.4))
                                            .frame(width: 7, height: 7)
                                        VStack(alignment: .leading, spacing: 1) {
                                            Text(net.name)
                                                .font(.system(size: 13, weight: .semibold))
                                                .lineLimit(1)
                                            Text("*.\(net.dns_suffix)")
                                                .font(.system(size: 10))
                                                .foregroundColor(.secondary)
                                                .lineLimit(1)
                                        }
                                        Spacer()
                                        Button {
                                            Task { await model.toggleNetwork(net) }
                                        } label: {
                                            if model.togglingNetworkId == net.id {
                                                Text("...")
                                            } else {
                                                Text(net.connected ? "Disconnect" : "Connect")
                                            }
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.mini)
                                        .disabled(model.togglingNetworkId != nil)
                                    }

                                    // Devices inside this network (when connected)
                                    if net.connected {
                                        Divider()
                                        VStack(spacing: 5) {
                                            // This Mac row
                                            let thisName = net.selfName.isEmpty ? cfg.node_name : net.selfName
                                            let thisIp = net.selfIp.isEmpty
                                                ? (model.liveSelfIp ?? (cfg.ipv4_cidr.split(separator: "/").first.map(String.init) ?? cfg.ipv4_cidr))
                                                : net.selfIp
                                            HStack(spacing: 6) {
                                                Circle()
                                                    .fill(Color.green)
                                                    .frame(width: 6, height: 6)
                                                Text(thisName)
                                                    .font(.system(size: 12, weight: .medium))
                                                    .lineLimit(1)
                                                Text("You")
                                                    .font(.system(size: 9.5, weight: .medium))
                                                    .foregroundColor(.secondary)
                                                    .padding(.horizontal, 5)
                                                    .padding(.vertical, 1)
                                                    .background(
                                                        RoundedRectangle(cornerRadius: 4)
                                                            .fill(Color.secondary.opacity(0.14))
                                                    )
                                                Spacer()
                                                Button {
                                                    model.copyText(thisIp, label: "self_\(net.id)")
                                                } label: {
                                                    Text(model.copiedLabel == "self_\(net.id)" ? "Copied" : thisIp)
                                                        .font(.system(size: 11, design: .monospaced))
                                                }
                                                .buttonStyle(.borderless)
                                            }

                                            // Peer rows
                                            if net.peers.isEmpty {
                                                Text("No other devices in this network")
                                                    .font(.system(size: 11))
                                                    .foregroundColor(.secondary)
                                                    .frame(maxWidth: .infinity, alignment: .leading)
                                                    .padding(.leading, 12)
                                            } else {
                                                ForEach(net.peers) { peer in
                                                    HStack(spacing: 6) {
                                                        Circle()
                                                            .fill(peer.online ? Color.green : Color.gray.opacity(0.4))
                                                            .frame(width: 6, height: 6)
                                                        Text(peer.name)
                                                            .font(.system(size: 12))
                                                            .lineLimit(1)
                                                        Spacer()
                                                        Button {
                                                            model.copyText(peer.ipv4, label: "\(net.id)_\(peer.id)")
                                                        } label: {
                                                            Text(model.copiedLabel == "\(net.id)_\(peer.id)" ? "Copied" : peer.ipv4)
                                                                .font(.system(size: 11, design: .monospaced))
                                                        }
                                                        .buttonStyle(.borderless)
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                .padding(10)
                                .background(
                                    RoundedRectangle(cornerRadius: 8)
                                        .fill(Color.primary.opacity(0.05))
                                )
                                .overlay(
                                    RoundedRectangle(cornerRadius: 8)
                                        .stroke(Color.primary.opacity(0.09), lineWidth: 1)
                                )
                            }
                        }
                        .background(
                            GeometryReader { geo in
                                Color.clear.preference(key: NetworksListHeightKey.self, value: geo.size.height)
                            }
                        )
                    }
                    .frame(height: min(max(networksListHeight, model.networkItems.isEmpty ? 0 : 60), 340))
                    .onPreferenceChange(NetworksListHeightKey.self) { h in
                        if abs(networksListHeight - h) > 0.5 {
                            networksListHeight = h
                        }
                    }
                }

                // Exit Node Selector (Static IP egress)
                let exitNodes = model.peers.filter { $0.approved && ($0.is_exit_node ?? false) }
                if !exitNodes.isEmpty {
                    Divider()
                    VStack(alignment: .leading, spacing: 6) {
                        Text("EXIT NODE (STATIC IP)")
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundColor(.secondary)
                        Picker("Exit Node", selection: Binding(
                            get: { model.activeExitNodeId ?? "" },
                            set: { val in
                                Task { await model.setExitNode(val.isEmpty ? nil : val) }
                            }
                        )) {
                            Text("Off (split mesh)").tag("")
                            ForEach(exitNodes) { node in
                                Text("\(node.name)\(node.online ? "" : " (offline)")").tag(node.id)
                            }
                        }
                        .pickerStyle(.menu)
                        .labelsHidden()
                    }
                }
            } else {
                // First-run onboarding
                VStack(alignment: .leading, spacing: 10) {
                    Text("Connect this Mac to your private network.")
                        .font(.system(size: 12.5))
                        .foregroundColor(.secondary)

                    if model.useSetupKey {
                        SecureField("Join Token (wb_join_...) or Setup Key", text: $model.authKeyInput)
                            .textFieldStyle(.roundedBorder)
                        if !model.authKeyInput.trimmingCharacters(in: .whitespaces).hasPrefix("wb_join_") {
                            TextField("Network ID (net_... — optional with wb_join_)", text: $model.networkIdInput)
                                .textFieldStyle(.roundedBorder)
                        }
                        Button {
                            Task { await model.connectWithSetupKey() }
                        } label: {
                            HStack {
                                Spacer()
                                Text(model.isBusy ? "Connecting..." : "Connect")
                                Spacer()
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(model.isBusy)
                    } else if model.awaitingCode {
                        Text("Enter the 6-digit code emailed to \(model.emailInput).")
                            .font(.system(size: 11.5))
                            .foregroundColor(.secondary)
                        TextField("123456", text: $model.codeInput)
                            .textFieldStyle(.roundedBorder)
                            .font(.system(size: 15, design: .monospaced))
                        Button {
                            Task { await model.verifyCodeAndConnect() }
                        } label: {
                            HStack {
                                Spacer()
                                Text(model.isBusy ? "Verifying..." : "Verify & Connect")
                                Spacer()
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(model.isBusy)
                        Button("Use a different email") {
                            model.awaitingCode = false
                            model.codeInput = ""
                            model.errorMessage = nil
                        }
                        .buttonStyle(.link)
                        .font(.system(size: 11))
                    } else {
                        TextField("you@company.com", text: $model.emailInput)
                            .textFieldStyle(.roundedBorder)
                        Button {
                            Task { await model.sendSignInCode() }
                        } label: {
                            HStack {
                                Spacer()
                                Text(model.isBusy ? "Sending..." : "Send Sign-In Code")
                                Spacer()
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(model.isBusy)
                    }

                    Button(model.useSetupKey ? "Sign in with email instead" : "Use a setup key instead") {
                        model.useSetupKey.toggle()
                        model.errorMessage = nil
                    }
                    .buttonStyle(.link)
                    .font(.system(size: 11))
                }
            }

            if let err = model.errorMessage {
                Text(err)
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundColor(.primary)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(8)
                    .background(
                        RoundedRectangle(cornerRadius: 6)
                            .fill(Color.red.opacity(0.18))
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 6)
                            .stroke(Color.red.opacity(0.45), lineWidth: 1)
                    )
            }

            Divider()

            // Footer
            HStack {
                Button("Console") {
                    model.openConsole()
                }
                .buttonStyle(.borderless)
                .font(.system(size: 12))

                Spacer()

                if model.config != nil {
                    Button("Sign Out") {
                        model.signOut()
                    }
                    .buttonStyle(.borderless)
                    .font(.system(size: 12))
                    .foregroundColor(.secondary)

                    Spacer()
                }

                Button("Quit") {
                    onQuit()
                }
                .buttonStyle(.borderless)
                .font(.system(size: 12))
                .foregroundColor(.secondary)
            }
        }
        .padding(16)
        .frame(width: 310)
        .fixedSize(horizontal: false, vertical: true)
    }
}

// MARK: - AppDelegate

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSPopoverDelegate {
    private var statusItem: NSStatusItem!
    private var popover: NSPopover!
    private var outsideClickMonitor: Any?
    private let model = WirebeamModel()
    private var sigtermSource: DispatchSourceSignal?
    private var sigintSource: DispatchSourceSignal?

    func applicationDidFinishLaunching(_ notification: Notification) {
        installEditMenu()
        installSignalHandlers()
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        if let button = statusItem.button {
            button.image = NSImage(systemSymbolName: "network", accessibilityDescription: "Wirebeam")
            button.image?.isTemplate = true
            button.action = #selector(togglePopover)
            button.target = self
        }

        popover = NSPopover()
        popover.behavior = .transient
        popover.delegate = self
        let hosting = NSHostingController(
            rootView: MenuBarContentView(model: model) { [weak self] in
                self?.model.stopDaemon()
                NSApplication.shared.terminate(nil)
            }
        )
        hosting.sizingOptions = [.preferredContentSize]
        popover.contentViewController = hosting

        // Open popover automatically on first launch so user sees the GUI immediately
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.35) { [weak self] in
            self?.showPopover()
        }
    }

    private func installSignalHandlers() {
        signal(SIGTERM, SIG_IGN)
        signal(SIGINT, SIG_IGN)

        let term = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
        term.setEventHandler { [weak self] in
            self?.model.stopDaemon()
            NSApplication.shared.terminate(nil)
        }
        term.resume()
        sigtermSource = term

        let intr = DispatchSource.makeSignalSource(signal: SIGINT, queue: .main)
        intr.setEventHandler { [weak self] in
            self?.model.stopDaemon()
            NSApplication.shared.terminate(nil)
        }
        intr.resume()
        sigintSource = intr
    }

    private func installEditMenu() {
        let mainMenu = NSMenu()

        let editMenuItem = NSMenuItem()
        let editMenu = NSMenu(title: "Edit")
        editMenu.addItem(withTitle: "Undo", action: Selector(("undo:")), keyEquivalent: "z")
        editMenu.addItem(NSMenuItem.separator())
        editMenu.addItem(withTitle: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editMenuItem.submenu = editMenu

        mainMenu.addItem(editMenuItem)
        NSApplication.shared.mainMenu = mainMenu
    }

    @objc private func togglePopover() {
        if popover.isShown {
            closePopover()
        } else {
            showPopover()
        }
    }

    private func showPopover() {
        guard let button = statusItem.button else { return }
        popover.contentViewController?.view.layoutSubtreeIfNeeded()
        popover.show(relativeTo: button.bounds, of: button, preferredEdge: .maxY)
        popover.contentViewController?.view.window?.makeKey()
        Task { await model.refreshStatus() }
        if #available(macOS 14.0, *) {
            NSApp.activate()
        } else {
            NSApplication.shared.activate(ignoringOtherApps: true)
        }
        removeOutsideClickMonitor()
        outsideClickMonitor = NSEvent.addGlobalMonitorForEvents(
            matching: [.leftMouseDown, .rightMouseDown, .otherMouseDown]
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.closePopover()
            }
        }
    }

    private func closePopover() {
        removeOutsideClickMonitor()
        if popover.isShown {
            popover.performClose(nil)
        }
    }

    private func removeOutsideClickMonitor() {
        if let monitor = outsideClickMonitor {
            NSEvent.removeMonitor(monitor)
            outsideClickMonitor = nil
        }
    }

    func popoverDidClose(_ notification: Notification) {
        removeOutsideClickMonitor()
    }

    func applicationDidResignActive(_ notification: Notification) {
        if popover.isShown {
            closePopover()
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
        removeOutsideClickMonitor()
        model.stopDaemon()
    }
}

MainActor.assumeIsolated {
    let myPid = ProcessInfo.processInfo.processIdentifier
    if let bundleId = Bundle.main.bundleIdentifier {
        let others = NSRunningApplication.runningApplications(withBundleIdentifier: bundleId)
            .filter { $0.processIdentifier != myPid }
        if !others.isEmpty {
            exit(0)
        }
    }
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    let delegate = AppDelegate()
    app.delegate = delegate
    app.run()
}
