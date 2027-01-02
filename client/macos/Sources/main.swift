import AppKit
import SwiftUI
import Foundation
import CryptoKit
import Darwin
import Security
import UniformTypeIdentifiers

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

struct PeerStats: Codable {
    let path: String?
    let tx_bytes: UInt64?
    let rx_bytes: UInt64?
    let relay_tx_bytes: UInt64?
    let relay_rx_bytes: UInt64?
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
    var meshAiEnabled: Bool = false
    var magicDnsEnabled: Bool = true
    var stats: [String: PeerStats] = [:]
}

struct PeerInfo: Codable, Identifiable {
    let id: String
    let name: String
    let ipv4_cidr: String
    let online: Bool
    let approved: Bool
    let is_exit_node: Bool?
    let tags: [String]?
    let nat_type: String?
    let egress_ip: String?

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
    let magic_dns_enabled: Bool?
    let mesh_ai_enabled: Bool?
    let approved: Bool
    let peers: [PeerInfo]
    let stats: [String: PeerStats]?
}

struct TunnelEntry: Identifiable {
    let id: String
    let slug: String
    let url: String?
    let targetPort: Int
    let targetHost: String
    let targetScheme: String
    let accessMode: String
    let label: String?
}

struct PortCheckResult: Identifiable {
    var id: Int { port }
    let port: Int
    let open: Bool
    let latencyMs: Double?
}

struct NetcheckReport {
    let checkedAt: Date
    let publicIp: String?
    let country: String?
    let colo: String?
    let dnsOk: Bool
    let dnsDetail: String
    let directCount: Int
    let relayCount: Int
    let natSummary: String
    let exitNodeLabel: String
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

// MARK: - Keychain & Private File Helpers

private struct TokenVault: Codable {
    var user_token: String?
    var device_tokens: [String: String] = [:]
}

private enum MacKeychain {
    #if WIREBEAM_DEV
    private static let service = "io.wirebeam.app.dev"
    #else
    private static let service = "io.wirebeam.app"
    #endif
    private static let vaultAccount = "tokens_v1"
    private static let cacheLock = NSLock()
    private static var cachedVault: TokenVault?

    static func save(_ value: String, account: String) throws {
        let data = Data(value.utf8)
        let baseQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        // Prefer SecItemUpdate so macOS preserves the item's existing Keychain ACL.
        let updateAttrs: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let updateStatus = SecItemUpdate(baseQuery as CFDictionary, updateAttrs as CFDictionary)
        if updateStatus == errSecSuccess {
            return
        }
        guard updateStatus == errSecItemNotFound else {
            throw keychainError(updateStatus, action: "update")
        }
        var attrs = baseQuery
        attrs[kSecValueData as String] = data
        attrs[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let addStatus = SecItemAdd(attrs as CFDictionary, nil)
        guard addStatus == errSecSuccess else {
            throw keychainError(addStatus, action: "save")
        }
    }

    static func loadVault() -> TokenVault {
        cacheLock.lock()
        if let existing = cachedVault {
            cacheLock.unlock()
            return existing
        }
        cacheLock.unlock()

        let loaded: TokenVault
        if let raw = try? load(account: vaultAccount),
           let data = raw.data(using: .utf8),
           let decoded = try? JSONDecoder().decode(TokenVault.self, from: data) {
            loaded = decoded
        } else {
            loaded = TokenVault()
        }

        cacheLock.lock()
        cachedVault = loaded
        cacheLock.unlock()
        return loaded
    }

    static func saveVault(_ vault: TokenVault) throws {
        let data = try JSONEncoder().encode(vault)
        guard let json = String(data: data, encoding: .utf8) else {
            throw keychainError(errSecParam, action: "encode")
        }
        try save(json, account: vaultAccount)
        cacheLock.lock()
        cachedVault = vault
        cacheLock.unlock()
    }

    static func clearVault(legacyNetworkIds: Set<String>) {
        cacheLock.lock()
        cachedVault = nil
        cacheLock.unlock()
        try? delete(account: vaultAccount)
        try? delete(account: "user_token")
        for id in legacyNetworkIds {
            try? delete(account: "device_token.\(id)")
        }
    }

    static func load(account: String) throws -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else {
            throw keychainError(status, action: "read")
        }
        guard let data = item as? Data, let value = String(data: data, encoding: .utf8) else {
            return nil
        }
        return value
    }

    static func delete(account: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw keychainError(status, action: "delete")
        }
    }

    private static func keychainError(_ status: OSStatus, action: String) -> NSError {
        let detail = (SecCopyErrorMessageString(status, nil) as String?) ?? "OSStatus \(status)"
        return NSError(
            domain: NSOSStatusErrorDomain,
            code: Int(status),
            userInfo: [NSLocalizedDescriptionKey: "Keychain \(action) failed: \(detail)"]
        )
    }
}

// MARK: - Release Redirect Guard

private final class ReleaseRedirectDelegate: NSObject, URLSessionTaskDelegate {
    private let allowRedirect: (URL) -> Bool

    init(allowRedirect: @escaping (URL) -> Bool) {
        self.allowRedirect = allowRedirect
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        guard let nextURL = request.url, allowRedirect(nextURL) else {
            completionHandler(nil)
            return
        }
        completionHandler(request)
    }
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

    // Power tools & telemetry state
    @Published var toastMessage: String?
    @Published var totalTxBytes: UInt64 = 0
    @Published var totalRxBytes: UInt64 = 0
    @Published var totalRelayBytes: UInt64 = 0
    @Published var txRateHistory: [Double] = []
    @Published var rxRateHistory: [Double] = []
    @Published var pingTarget: String = ""
    @Published var pingRunning = false
    @Published var pingSamples: [Double] = []
    @Published var pingSummary: String?
    @Published var pingError: String?
    @Published var portCheckTarget: String = ""
    @Published var customPortInput: String = ""
    @Published var portCheckRunning = false
    @Published var portCheckResults: [PortCheckResult] = []
    @Published var netcheckRunning = false
    @Published var netcheckReport: NetcheckReport?
    @Published var tunnelsByNetwork: [String: [TunnelEntry]] = [:]
    @Published var isLoadingTunnels = false
    @Published var isCreatingTunnel = false
    @Published var tunnelError: String?

    private var toastToken: UUID?
    private var lastTrafficSampleAt: Date?
    private var lastTotalTx: UInt64 = 0
    private var lastTotalRx: UInt64 = 0

    private var daemonProcess: Process?
    private var ownsDaemonSocket = false
    private var pollTimer: Timer?
    private var updateTimer: Timer?
    #if WIREBEAM_DEV
    private let controlBase = "https://dev.wirebeam.io"
    private let releasesBase = "https://dev.wirebeam.io/releases"
    private let allowedReleaseHost = "dev.wirebeam.io"
    let appDisplayName = "Wirebeam Dev"
    private let daemonLabel = "io.wirebeam.daemon.dev"
    private let socketDir = "/var/run/wirebeam-dev"
    private let socketPath = "/var/run/wirebeam-dev/daemon.sock"
    private let launchDaemonPlist = "/Library/LaunchDaemons/io.wirebeam.daemon.dev.plist"
    private let daemonSupportDir = "/Library/Application Support/WirebeamDev"
    private let daemonLogOut = "/var/log/wirebeam-daemon-dev.log"
    private let daemonLogErr = "/var/log/wirebeam-daemon-dev.err"
    #else
    private let controlBase = "https://app.wirebeam.io"
    private let releasesBase = "https://wirebeam.io/releases"
    private let allowedReleaseHost = "wirebeam.io"
    let appDisplayName = "Wirebeam"
    private let daemonLabel = "io.wirebeam.daemon"
    private let socketDir = "/var/run/wirebeam"
    private let socketPath = "/var/run/wirebeam/daemon.sock"
    private let launchDaemonPlist = "/Library/LaunchDaemons/io.wirebeam.daemon.plist"
    private let daemonSupportDir = "/Library/Application Support/Wirebeam"
    private let daemonLogOut = "/var/log/wirebeam-daemon.log"
    private let daemonLogErr = "/var/log/wirebeam-daemon.err"
    #endif
    let currentVersion = (Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String) ?? "0.1.0"
    private let currentBuild = (Bundle.main.infoDictionary?["CFBundleVersion"] as? String) ?? "1"
    private var daemonConfigDir: String { "\(daemonSupportDir)/config" }
    private var daemonBinaryDest: String { "\(daemonSupportDir)/wirebeam-daemon" }
    @Published var systemTunnelEnabled = false

    private var configDir: URL {
        #if WIREBEAM_DEV
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".config/wirebeam-dev", isDirectory: true)
        #else
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".config/wirebeam", isDirectory: true)
        #endif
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

    private static func ensurePrivateDir(_ dir: URL) throws {
        try FileManager.default.createDirectory(
            at: dir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        var st = stat()
        guard lstat(dir.path, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR else {
            throw NSError(
                domain: "Wirebeam",
                code: 30,
                userInfo: [NSLocalizedDescriptionKey: "Refusing to use non-directory config path: \(dir.path)"]
            )
        }
        guard chmod(dir.path, 0o700) == 0 else {
            let err = String(cString: strerror(errno))
            throw NSError(
                domain: "Wirebeam",
                code: 31,
                userInfo: [NSLocalizedDescriptionKey: "Could not set 0700 permissions on \(dir.path): \(err)"]
            )
        }
    }

    private static func writePrivateFileAtomically(_ data: Data, to url: URL) throws {
        let dir = url.deletingLastPathComponent()
        try ensurePrivateDir(dir)
        let tmpURL = dir.appendingPathComponent(".\(url.lastPathComponent).tmp.\(UUID().uuidString)")
        let tmpPath = tmpURL.path
        let fd = open(tmpPath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard fd >= 0 else {
            let err = String(cString: strerror(errno))
            throw NSError(
                domain: "Wirebeam",
                code: 32,
                userInfo: [NSLocalizedDescriptionKey: "Could not create private file \(url.lastPathComponent): \(err)"]
            )
        }
        var succeeded = false
        defer {
            if !succeeded {
                unlink(tmpPath)
            }
        }
        do {
            try data.withUnsafeBytes { rawBuf in
                guard let base = rawBuf.baseAddress else { return }
                var offset = 0
                let total = rawBuf.count
                while offset < total {
                    let written = write(fd, base.advanced(by: offset), total - offset)
                    if written < 0 {
                        if errno == EINTR { continue }
                        let err = String(cString: strerror(errno))
                        throw NSError(
                            domain: "Wirebeam",
                            code: 33,
                            userInfo: [NSLocalizedDescriptionKey: "Could not write private file \(url.lastPathComponent): \(err)"]
                        )
                    }
                    offset += written
                }
            }
            guard fsync(fd) == 0 else {
                let err = String(cString: strerror(errno))
                throw NSError(
                    domain: "Wirebeam",
                    code: 34,
                    userInfo: [NSLocalizedDescriptionKey: "Could not flush private file \(url.lastPathComponent): \(err)"]
                )
            }
        } catch {
            close(fd)
            throw error
        }
        guard close(fd) == 0 else {
            let err = String(cString: strerror(errno))
            throw NSError(
                domain: "Wirebeam",
                code: 35,
                userInfo: [NSLocalizedDescriptionKey: "Could not close private file \(url.lastPathComponent): \(err)"]
            )
        }
        guard rename(tmpPath, url.path) == 0 else {
            let err = String(cString: strerror(errno))
            throw NSError(
                domain: "Wirebeam",
                code: 36,
                userInfo: [NSLocalizedDescriptionKey: "Could not atomically replace \(url.lastPathComponent): \(err)"]
            )
        }
        succeeded = true
    }

    private func daemonStagedConfig(_ cfg: DeviceConfig) -> DeviceConfig {
        var staged = cfg
        staged.private_key_path = "\(daemonConfigDir)/private.key"
        return staged
    }

    private func daemonStagedMultiConfig(_ multi: MultiNetworkConfig) -> MultiNetworkConfig {
        var staged = multi
        // Keep user_token in Keychain only; never copy it into the root daemon config directory.
        staged.user_token = nil
        let daemonKeyPath = "\(daemonConfigDir)/private.key"
        for idx in staged.networks.indices {
            staged.networks[idx].private_key_path = daemonKeyPath
        }
        return staged
    }

    private func stageDaemonConfigFiles(into stageCfgDir: URL) throws -> [String] {
        var stagedConfigFiles: [String] = []
        if let cfg = config {
            try Self.ensurePrivateDir(stageCfgDir)
            let cfgData = try JSONEncoder().encode(daemonStagedConfig(cfg))
            try Self.writePrivateFileAtomically(cfgData, to: stageCfgDir.appendingPathComponent("state.json"))
            stagedConfigFiles.append("state.json")
        }
        if let multi = multiConfig {
            try Self.ensurePrivateDir(stageCfgDir)
            let multiData = try JSONEncoder().encode(daemonStagedMultiConfig(multi))
            try Self.writePrivateFileAtomically(multiData, to: stageCfgDir.appendingPathComponent("networks.json"))
            stagedConfigFiles.append("networks.json")
        }
        if FileManager.default.fileExists(atPath: keyURL.path) {
            try Self.ensurePrivateDir(stageCfgDir)
            let keyData = try Data(contentsOf: keyURL)
            try Self.writePrivateFileAtomically(keyData, to: stageCfgDir.appendingPathComponent("private.key"))
            stagedConfigFiles.append("private.key")
        }
        return stagedConfigFiles
    }

    private func daemonConfigInstallSnippet(stageCfgDir: URL, files: [String], clearExisting: Bool) -> String {
        var cmds: [String] = []
        let allFiles = ["state.json", "networks.json", "private.key"]
        if clearExisting {
            for fname in allFiles where !files.contains(fname) {
                let qDst = Self.shellQuote("\(daemonConfigDir)/\(fname)")
                cmds.append("rm -f \(qDst)")
            }
        }
        for fname in files {
            let qSrc = Self.shellQuote(stageCfgDir.appendingPathComponent(fname).path)
            let qTmp = Self.shellQuote("\(daemonConfigDir)/.\(fname).tmp")
            let qDst = Self.shellQuote("\(daemonConfigDir)/\(fname)")
            cmds.append("cp \(qSrc) \(qTmp); chown root:wheel \(qTmp); chmod 600 \(qTmp); mv -f \(qTmp) \(qDst)")
        }
        return cmds.joined(separator: "; ")
    }

    @discardableResult
    func syncConfigToSystemDaemon(clearExisting: Bool = false) -> Bool {
        let stageDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(daemonLabel)-cfg-\(UUID().uuidString)", isDirectory: true)
        let stageCfgDir = stageDir.appendingPathComponent("config", isDirectory: true)
        let stagedConfigFiles: [String]
        do {
            try Self.ensurePrivateDir(stageDir)
            stagedConfigFiles = try stageDaemonConfigFiles(into: stageCfgDir)
        } catch {
            try? FileManager.default.removeItem(at: stageDir)
            errorMessage = "Could not prepare system daemon configuration: \(error.localizedDescription)"
            return false
        }
        defer { try? FileManager.default.removeItem(at: stageDir) }

        let qSupport = Self.shellQuote(daemonSupportDir)
        let qCfgDir = Self.shellQuote(daemonConfigDir)
        let cfgCmds = daemonConfigInstallSnippet(
            stageCfgDir: stageCfgDir,
            files: stagedConfigFiles,
            clearExisting: clearExisting
        )
        let shellCmd = [
            "set -eu",
            "test -d '/Library/Application Support' && test ! -L '/Library/Application Support'",
            "test \"$(stat -f '%u' '/Library/Application Support')\" -eq 0",
            "mkdir -p \(qSupport) \(qCfgDir)",
            "test ! -L \(qSupport) && test ! -L \(qCfgDir)",
            "chown root:wheel \(qSupport)",
            "chmod 755 \(qSupport)",
            "chown root:wheel \(qCfgDir)",
            "chmod 700 \(qCfgDir)",
            cfgCmds,
        ].filter { !$0.isEmpty }.joined(separator: "; ")

        let script = "do shell script \"\(Self.appleScriptStringEscape(shellCmd))\" with administrator privileges"
        guard let appleScript = NSAppleScript(source: script) else {
            errorMessage = "Could not invoke administrator helper to sync daemon config."
            return false
        }
        var errDict: NSDictionary?
        appleScript.executeAndReturnError(&errDict)
        if let errDict {
            errorMessage = (errDict[NSAppleScript.errorMessage] as? String) ?? "Admin authorization canceled."
            return false
        }
        return true
    }

    @discardableResult
    private func clearSystemDaemonConfig() -> Bool {
        let qSupport = Self.shellQuote(daemonSupportDir)
        let qCfgDir = Self.shellQuote(daemonConfigDir)
        let qState = Self.shellQuote("\(daemonConfigDir)/state.json")
        let qNetworks = Self.shellQuote("\(daemonConfigDir)/networks.json")
        let qKey = Self.shellQuote("\(daemonConfigDir)/private.key")
        let shellCmd = [
            "set -eu",
            "if [ -d '/Library/Application Support' ] && [ ! -L '/Library/Application Support' ] && [ \"$(stat -f '%u' '/Library/Application Support')\" -eq 0 ] && [ -d \(qSupport) ] && [ ! -L \(qSupport) ] && [ -d \(qCfgDir) ] && [ ! -L \(qCfgDir) ]; then rm -f \(qState) \(qNetworks) \(qKey); fi",
        ].joined(separator: "; ")

        let script = "do shell script \"\(Self.appleScriptStringEscape(shellCmd))\" with administrator privileges"
        guard let appleScript = NSAppleScript(source: script) else {
            errorMessage = "Could not clear root daemon credentials."
            return false
        }
        var errDict: NSDictionary?
        appleScript.executeAndReturnError(&errDict)
        if let errDict {
            errorMessage = (errDict[NSAppleScript.errorMessage] as? String) ?? "Signed out locally, but root daemon credentials were not removed."
            return false
        }
        return true
    }

    func installAndStartSystemDaemon() {
        let bin = bundledBinary(named: "wirebeam-daemon")
        guard FileManager.default.isExecutableFile(atPath: bin) else {
            errorMessage = "Bundled wirebeam-daemon binary not found."
            return
        }
        let plistDict: [String: Any] = [
            "Label": daemonLabel,
            "ProgramArguments": [daemonBinaryDest],
            "EnvironmentVariables": [
                "WIREBEAM_CONFIG_DIR": daemonConfigDir,
                "WIREBEAM_SOCKET": socketPath,
            ],
            "RunAtLoad": true,
            "KeepAlive": true,
            "StandardOutPath": daemonLogOut,
            "StandardErrorPath": daemonLogErr,
        ]
        let stageDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(daemonLabel)-stage-\(UUID().uuidString)", isDirectory: true)
        let tmpPlist = stageDir.appendingPathComponent("\(daemonLabel).plist")
        let stageCfgDir = stageDir.appendingPathComponent("config", isDirectory: true)
        var stagedConfigFiles: [String] = []
        do {
            try Self.ensurePrivateDir(stageDir)
            let plistData = try PropertyListSerialization.data(
                fromPropertyList: plistDict,
                format: .xml,
                options: 0
            )
            try Self.writePrivateFileAtomically(plistData, to: tmpPlist)

            // Materialize hydrated config files for the root-owned daemon config dir
            // with private_key_path rewritten to daemonConfigDir and without user_token.
            stagedConfigFiles = try stageDaemonConfigFiles(into: stageCfgDir)
        } catch {
            try? FileManager.default.removeItem(at: stageDir)
            errorMessage = "Could not prepare LaunchDaemon: \(error.localizedDescription)"
            return
        }
        defer { try? FileManager.default.removeItem(at: stageDir) }
        daemonProcess?.terminate()
        daemonProcess = nil
        ownsDaemonSocket = false

        let qBin = Self.shellQuote(bin)
        let qSupport = Self.shellQuote(daemonSupportDir)
        let qCfgDir = Self.shellQuote(daemonConfigDir)
        let qBinDest = Self.shellQuote(daemonBinaryDest)
        let qBinTmp = Self.shellQuote("\(daemonSupportDir)/.wirebeam-daemon.tmp")
        let qSockDir = Self.shellQuote(socketDir)
        let qSock = Self.shellQuote(socketPath)
        let qTmp = Self.shellQuote(tmpPlist.path)
        let qDest = Self.shellQuote(launchDaemonPlist)
        let qLabel = Self.shellQuote(daemonLabel)

        let cfgInstallCmds = daemonConfigInstallSnippet(
            stageCfgDir: stageCfgDir,
            files: stagedConfigFiles,
            clearExisting: true
        )

        let shellCmd = [
            "set -eu",
            "test -d '/Library/Application Support' && test ! -L '/Library/Application Support'",
            "test \"$(stat -f '%u' '/Library/Application Support')\" -eq 0",
            "mkdir -p \(qSupport) \(qCfgDir) \(qSockDir)",
            "test ! -L \(qSupport) && test ! -L \(qCfgDir) && test ! -L \(qSockDir)",
            "chown root:wheel \(qSupport)",
            "chmod 755 \(qSupport)",
            "chown root:wheel \(qCfgDir)",
            "chmod 700 \(qCfgDir)",
            "chown root:wheel \(qSockDir)",
            "chmod 755 \(qSockDir)",
            "rm -f \(qSock)",
            "test -f \(qBin)",
            "cp \(qBin) \(qBinTmp)",
            "chown root:wheel \(qBinTmp)",
            "chmod 755 \(qBinTmp)",
            "mv -f \(qBinTmp) \(qBinDest)",
            cfgInstallCmds.trimmingCharacters(in: .whitespacesAndNewlines),
            "cp \(qTmp) \(qDest)",
            "chown root:wheel \(qDest)",
            "chmod 644 \(qDest)",
            "launchctl bootout system/\(qLabel) 2>/dev/null || true",
            "launchctl bootstrap system \(qDest)",
        ].filter { !$0.isEmpty }.joined(separator: "; ")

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

    private func deviceTokenAccount(for networkId: String) -> String {
        "device_token.\(networkId)"
    }

    func loadConfig() {
        var vault = MacKeychain.loadVault()
        var vaultDirty = false

        var loadedCfg: DeviceConfig?
        if let data = try? Data(contentsOf: configURL),
           var decoded = try? JSONDecoder().decode(DeviceConfig.self, from: data) {
            let diskTok = decoded.device_token
            if !diskTok.isEmpty {
                if vault.device_tokens[decoded.network_id] != diskTok {
                    vault.device_tokens[decoded.network_id] = diskTok
                    vaultDirty = true
                }
            } else if let tok = vault.device_tokens[decoded.network_id], !tok.isEmpty {
                decoded.device_token = tok
                // Heal state.json so the root LaunchDaemon can read device_token.
                if let healedData = try? JSONEncoder().encode(decoded) {
                    try? Self.writePrivateFileAtomically(healedData, to: configURL)
                }
            } else if let legacy = try? MacKeychain.load(account: deviceTokenAccount(for: decoded.network_id)), !legacy.isEmpty {
                decoded.device_token = legacy
                vault.device_tokens[decoded.network_id] = legacy
                vaultDirty = true
                try? MacKeychain.delete(account: deviceTokenAccount(for: decoded.network_id))
                if let healedData = try? JSONEncoder().encode(decoded) {
                    try? Self.writePrivateFileAtomically(healedData, to: configURL)
                }
            }
            loadedCfg = decoded
        }
        config = loadedCfg

        if let data = try? Data(contentsOf: networksURL),
           var decoded = try? JSONDecoder().decode(MultiNetworkConfig.self, from: data) {
            var needsRewrite = false
            if let legacyUserTok = decoded.user_token, !legacyUserTok.isEmpty {
                vault.user_token = legacyUserTok
                vaultDirty = true
                needsRewrite = true
            } else if let userTok = vault.user_token, !userTok.isEmpty {
                decoded.user_token = userTok
            } else if let legacyUser = try? MacKeychain.load(account: "user_token"), !legacyUser.isEmpty {
                decoded.user_token = legacyUser
                vault.user_token = legacyUser
                vaultDirty = true
                try? MacKeychain.delete(account: "user_token")
            }
            for idx in decoded.networks.indices {
                let netId = decoded.networks[idx].network_id
                let diskDevTok = decoded.networks[idx].device_token
                if !diskDevTok.isEmpty {
                    if vault.device_tokens[netId] != diskDevTok {
                        vault.device_tokens[netId] = diskDevTok
                        vaultDirty = true
                    }
                } else if let devTok = vault.device_tokens[netId], !devTok.isEmpty {
                    decoded.networks[idx].device_token = devTok
                    needsRewrite = true
                } else if let legacyDev = try? MacKeychain.load(account: deviceTokenAccount(for: netId)), !legacyDev.isEmpty {
                    decoded.networks[idx].device_token = legacyDev
                    vault.device_tokens[netId] = legacyDev
                    vaultDirty = true
                    needsRewrite = true
                    try? MacKeychain.delete(account: deviceTokenAccount(for: netId))
                }
            }
            if needsRewrite {
                do {
                    // Keep user_token in Keychain only; keep device_token on disk (0600) for the root daemon.
                    var sanitized = decoded
                    sanitized.user_token = nil
                    let sanitizedData = try JSONEncoder().encode(sanitized)
                    try Self.writePrivateFileAtomically(sanitizedData, to: networksURL)
                } catch {
                    errorMessage = error.localizedDescription
                }
            }
            multiConfig = decoded
        } else if let cfg = config {
            multiConfig = MultiNetworkConfig(
                control_url: cfg.control_url,
                user_token: vault.user_token,
                networks: [NetworkProfile(config: cfg, enabled: true)]
            )
        } else {
            multiConfig = nil
        }

        if vaultDirty {
            do {
                try MacKeychain.saveVault(vault)
            } catch {
                errorMessage = error.localizedDescription
            }
        }
    }

    func saveMultiConfig(_ multi: MultiNetworkConfig) throws {
        var vault = MacKeychain.loadVault()
        if let userToken = multi.user_token, !userToken.isEmpty {
            vault.user_token = userToken
        } else {
            vault.user_token = nil
        }
        var sanitized = multi
        // Keep user_token in Keychain only; persist device_token in 0600 networks.json for the root daemon.
        sanitized.user_token = nil
        for idx in sanitized.networks.indices {
            let tok = sanitized.networks[idx].device_token
            if !tok.isEmpty {
                vault.device_tokens[sanitized.networks[idx].network_id] = tok
            }
        }
        try MacKeychain.saveVault(vault)
        let data = try JSONEncoder().encode(sanitized)
        try Self.writePrivateFileAtomically(data, to: networksURL)
        multiConfig = multi
    }

    func saveConfig(_ cfg: DeviceConfig) throws {
        if !cfg.device_token.isEmpty {
            var vault = MacKeychain.loadVault()
            vault.device_tokens[cfg.network_id] = cfg.device_token
            try MacKeychain.saveVault(vault)
        }
        // Persist device_token in 0600 state.json so the root LaunchDaemon can authenticate.
        let data = try JSONEncoder().encode(cfg)
        try Self.writePrivateFileAtomically(data, to: configURL)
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
        env["WIREBEAM_CONFIG_DIR"] = configDir.path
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
            ownsDaemonSocket = true
            isConnected = true
            errorMessage = nil
            Task { await refreshStatus() }
        } catch {
            errorMessage = "Failed to start daemon: \(error.localizedDescription)"
            isConnected = false
        }
    }

    private func cleanupOrphanedDaemons() {
        guard !systemTunnelEnabled, ownsDaemonSocket else { return }
        ownsDaemonSocket = false
        try? FileManager.default.removeItem(atPath: socketPath)
    }

    func stopDaemon() {
        daemonProcess?.terminate()
        daemonProcess = nil
        cleanupOrphanedDaemons()
        isConnected = false
    }

    func signOut() {
        var rootCleanupError: String?
        if systemTunnelEnabled {
            _ = Self.sendIpcCommandSync(socketPath: socketPath, cmd: "down")
            if !clearSystemDaemonConfig() {
                rootCleanupError = errorMessage ?? "Signed out locally, but root daemon credentials were not removed."
            }
        }
        stopDaemon()
        var networkIds = Set<String>()
        if let cfgId = config?.network_id, !cfgId.isEmpty {
            networkIds.insert(cfgId)
        }
        if let multi = multiConfig {
            for p in multi.networks where !p.network_id.isEmpty {
                networkIds.insert(p.network_id)
            }
        }
        MacKeychain.clearVault(legacyNetworkIds: networkIds)
        try? FileManager.default.removeItem(at: configURL)
        try? FileManager.default.removeItem(at: networksURL)
        config = nil
        multiConfig = nil
        networkItems = []
        peers = []
        errorMessage = rootCleanupError
    }

    func showToast(_ message: String) {
        let token = UUID()
        toastToken = token
        toastMessage = message
        Task {
            try? await Task.sleep(nanoseconds: 1_800_000_000)
            if self.toastToken == token {
                self.toastMessage = nil
            }
        }
    }

    func copyText(_ text: String, label: String, toast: String? = nil) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        copiedLabel = label
        if let toast {
            showToast(toast)
        } else {
            showToast("Copied \(text)")
        }
        Task {
            try? await Task.sleep(nanoseconds: 1_500_000_000)
            if self.copiedLabel == label {
                self.copiedLabel = nil
            }
        }
    }

    func openInBrowser(_ urlString: String) {
        guard let url = URL(string: urlString),
              let scheme = url.scheme?.lowercased(),
              scheme == "http" || scheme == "https" else {
            showToast("Invalid URL")
            return
        }
        NSWorkspace.shared.open(url)
    }

    func openSSH(host: String) {
        let cleaned = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty,
              let allowed = cleaned.addingPercentEncoding(withAllowedCharacters: .urlHostAllowed),
              let url = URL(string: "ssh://\(allowed)") else {
            showToast("Invalid SSH host")
            return
        }
        NSWorkspace.shared.open(url)
    }

    static func formatBytes(_ bytes: UInt64) -> String {
        let val = Double(bytes)
        if bytes < 1_024 { return "\(bytes) B" }
        if bytes < 1_048_576 { return String(format: "%.1f KB", val / 1_024.0) }
        if bytes < 1_073_741_824 { return String(format: "%.1f MB", val / 1_048_576.0) }
        return String(format: "%.2f GB", val / 1_073_741_824.0)
    }

    private func isSafeHost(_ raw: String) -> Bool {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty, s.count <= 253 else { return false }
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-")
        return s.unicodeScalars.allSatisfy { allowed.contains($0) } && !s.hasPrefix("-")
    }

    // MARK: - Live Ping

    func runPing(host: String) {
        let target = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard isSafeHost(target) else {
            pingError = "Enter a valid hostname or IP address."
            pingSummary = nil
            pingSamples = []
            return
        }
        pingTarget = target
        pingRunning = true
        pingError = nil
        pingSummary = nil
        pingSamples = []

        Task {
            let result = await Task.detached(priority: .utility) { () -> (samples: [Double], summary: String?, error: String?) in
                let proc = Process()
                proc.executableURL = URL(fileURLWithPath: "/sbin/ping")
                proc.arguments = ["-c", "4", "-W", "1500", target]
                let outPipe = Pipe()
                let errPipe = Pipe()
                proc.standardOutput = outPipe
                proc.standardError = errPipe
                do {
                    try proc.run()
                    proc.waitUntilExit()
                } catch {
                    return ([], nil, "Failed to launch ping: \(error.localizedDescription)")
                }
                let outText = String(data: outPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
                let errText = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
                var samples: [Double] = []
                if let re = try? NSRegularExpression(pattern: #"time=([0-9]+(?:\.[0-9]+)?)\s*ms"#) {
                    let ns = outText as NSString
                    for match in re.matches(in: outText, range: NSRange(location: 0, length: ns.length)) {
                        if match.numberOfRanges > 1, let ms = Double(ns.substring(with: match.range(at: 1))) {
                            samples.append(ms)
                        }
                    }
                }
                let lines = outText.split(separator: "\n").map(String.init)
                let lossLine = lines.first(where: { $0.contains("packet loss") })
                let rttLine = lines.first(where: { $0.contains("round-trip") || $0.contains("min/avg/max") })
                var summaryParts: [String] = []
                if let lossLine {
                    if let pctRange = lossLine.range(of: #"[0-9]+(?:\.[0-9]+)?% packet loss"#, options: .regularExpression) {
                        summaryParts.append(String(lossLine[pctRange]))
                    }
                }
                if let rttLine, let eqIdx = rttLine.firstIndex(of: "=") {
                    let vals = rttLine[rttLine.index(after: eqIdx)...]
                        .trimmingCharacters(in: .whitespaces)
                        .components(separatedBy: "/")
                    if vals.count >= 3 {
                        summaryParts.append("avg \(vals[1]) ms (min \(vals[0]), max \(vals[2]))")
                    }
                }
                if !samples.isEmpty {
                    let summary = summaryParts.isEmpty ? "\(samples.count)/4 replies" : summaryParts.joined(separator: " · ")
                    return (samples, summary, nil)
                }
                if proc.terminationStatus != 0 {
                    let msg = errText.trimmingCharacters(in: .whitespacesAndNewlines)
                    return ([], nil, msg.isEmpty ? (lossLine ?? "No reply from \(target)") : msg)
                }
                return ([], lossLine ?? "No replies received", nil)
            }.value

            self.pingSamples = result.samples
            self.pingSummary = result.summary
            self.pingError = result.error
            self.pingRunning = false
        }
    }

    // MARK: - Live TCP Port Check

    nonisolated private static func probeTcpPort(host: String, port: Int, timeoutMs: Int32 = 1200) -> PortCheckResult {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        var resPtr: UnsafeMutablePointer<addrinfo>?
        let portStr = String(port)
        let gai = getaddrinfo(host, portStr, &hints, &resPtr)
        guard gai == 0, let first = resPtr else {
            return PortCheckResult(port: port, open: false, latencyMs: nil)
        }
        defer { freeaddrinfo(resPtr) }

        var cur: UnsafeMutablePointer<addrinfo>? = first
        while let info = cur {
            let fd = socket(info.pointee.ai_family, info.pointee.ai_socktype, info.pointee.ai_protocol)
            if fd >= 0 {
                let start = DispatchTime.now().uptimeNanoseconds
                let flags = fcntl(fd, F_GETFL, 0)
                if flags >= 0 { _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK) }
                let rc = connect(fd, info.pointee.ai_addr, info.pointee.ai_addrlen)
                var isOpen = false
                if rc == 0 {
                    isOpen = true
                } else if errno == EINPROGRESS {
                    var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                    let prc = Darwin.poll(&pfd, 1, timeoutMs)
                    if prc > 0 && (pfd.revents & Int16(POLLOUT)) != 0 {
                        var soErr: Int32 = 0
                        var len = socklen_t(MemoryLayout<Int32>.size)
                        if getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &len) == 0 && soErr == 0 {
                            isOpen = true
                        }
                    }
                }
                close(fd)
                let elapsedMs = Double(DispatchTime.now().uptimeNanoseconds - start) / 1_000_000.0
                if isOpen {
                    return PortCheckResult(port: port, open: true, latencyMs: elapsedMs)
                }
            }
            cur = info.pointee.ai_next
        }
        return PortCheckResult(port: port, open: false, latencyMs: nil)
    }

    func runPortCheck(host: String, ports: [Int]) {
        let target = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard isSafeHost(target) else {
            showToast("Enter a valid host")
            return
        }
        let validPorts = Array(Set(ports.filter { $0 >= 1 && $0 <= 65535 })).sorted()
        guard !validPorts.isEmpty else { return }

        portCheckTarget = target
        portCheckRunning = true
        portCheckResults = []

        Task {
            let results = await Task.detached(priority: .utility) { () -> [PortCheckResult] in
                await withTaskGroup(of: PortCheckResult.self) { group in
                    for p in validPorts {
                        group.addTask {
                            Self.probeTcpPort(host: target, port: p, timeoutMs: 1200)
                        }
                    }
                    var collected: [PortCheckResult] = []
                    for await r in group { collected.append(r) }
                    return collected.sorted { $0.port < $1.port }
                }
            }.value
            self.portCheckResults = results
            self.portCheckRunning = false
        }
    }

    // MARK: - Netcheck / NAT Doctor

    func runNetcheck(activeNet: RemoteNetwork?) async {
        netcheckRunning = true
        defer { netcheckRunning = false }

        // 1) Public egress IP + Cloudflare colo/country
        var pubIp: String?
        var country: String?
        var colo: String?
        if let traceURL = URL(string: "https://1.1.1.1/cdn-cgi/trace") {
            var req = URLRequest(url: traceURL)
            req.timeoutInterval = 5
            if let (data, resp) = try? await URLSession.shared.data(for: req),
               let http = resp as? HTTPURLResponse, http.statusCode == 200,
               let text = String(data: data, encoding: .utf8) {
                for line in text.split(separator: "\n") {
                    if line.hasPrefix("ip=") { pubIp = String(line.dropFirst(3)) }
                    else if line.hasPrefix("loc=") { country = String(line.dropFirst(4)) }
                    else if line.hasPrefix("colo=") { colo = String(line.dropFirst(5)) }
                }
            }
        }

        // 2) BeamDNS resolve check via daemon IPC
        var dnsOk = false
        var dnsDetail = "No active network"
        if let net = activeNet, net.connected, !net.dns_suffix.isEmpty {
            let candidateHost = !net.selfName.isEmpty
                ? "\(net.selfName).\(net.dns_suffix)"
                : (net.peers.first.map { "\($0.name).\(net.dns_suffix)" } ?? "ai.\(net.dns_suffix)")
            let payload: [String: String] = ["cmd": "resolve", "name": candidateHost]
            if let data = try? JSONSerialization.data(withJSONObject: payload),
               let line = String(data: data, encoding: .utf8),
               let res = await sendIpcJson(line) {
                dnsOk = res.ok
                dnsDetail = res.ok ? "\(candidateHost) → \(res.message)" : res.message
            } else {
                dnsDetail = "Daemon IPC unavailable"
            }
        }

        // 3) Direct vs Relay + NAT summary across connected networks
        var directCount = 0
        var relayCount = 0
        var natCounts: [String: Int] = [:]
        for n in networkItems where n.connected {
            for p in n.peers {
                if let path = n.stats[p.id]?.path?.lowercased() {
                    if path == "direct" { directCount += 1 }
                    else if path == "relay" { relayCount += 1 }
                }
                if let nt = p.nat_type, !nt.isEmpty, nt != "unknown" {
                    natCounts[nt.capitalized, default: 0] += 1
                }
            }
        }
        let natSummary = natCounts.isEmpty
            ? "No peer NAT data yet"
            : natCounts.sorted { $0.key < $1.key }.map { "\($0.key): \($0.value)" }.joined(separator: " · ")

        let exitLabel: String
        if let exId = activeExitNodeId, let peer = peers.first(where: { $0.id == exId }) {
            exitLabel = "\(peer.name)\(peer.egress_ip.map { " (\($0))" } ?? "")"
        } else {
            exitLabel = "Off (split mesh)"
        }

        netcheckReport = NetcheckReport(
            checkedAt: Date(),
            publicIp: pubIp,
            country: country,
            colo: colo,
            dnsOk: dnsOk,
            dnsDetail: dnsDetail,
            directCount: directCount,
            relayCount: relayCount,
            natSummary: natSummary,
            exitNodeLabel: exitLabel
        )
    }

    // MARK: - Quick Copy & Exports

    private func networkDevices(net: RemoteNetwork) -> [(name: String, ip: String, fqdn: String, online: Bool, role: String, path: String)] {
        let thisName = net.selfName.isEmpty ? (config?.node_name ?? "this-mac") : net.selfName
        let thisIp = net.selfIp.isEmpty ? (liveSelfIp ?? "") : net.selfIp
        var rows: [(String, String, String, Bool, String, String)] = [
            (thisName, thisIp, "\(thisName).\(net.dns_suffix)", net.connected, "you", "local")
        ]
        for p in net.peers {
            let role = (p.is_exit_node == true) ? "exit" : "peer"
            let path = net.stats[p.id]?.path ?? "-"
            rows.append((p.name, p.ipv4, "\(p.name).\(net.dns_suffix)", p.online, role, path))
        }
        return rows
    }

    func copyPeersMarkdown(net: RemoteNetwork) {
        let rows = networkDevices(net: net)
        var lines = [
            "### \(net.name) (`*.\(net.dns_suffix)`)",
            "",
            "| Device | IP | BeamDNS | Status | Path |",
            "| --- | --- | --- | --- | --- |"
        ]
        for r in rows {
            lines.append("| \(r.name)\(r.role == "you" ? " (You)" : r.role == "exit" ? " (Exit)" : "") | `\(r.ip)` | `\(r.fqdn)` | \(r.online ? "online" : "offline") | \(r.path) |")
        }
        copyText(lines.joined(separator: "\n"), label: "exp_md", toast: "Copied Markdown table")
    }

    func copyPeersCSV(net: RemoteNetwork) {
        let rows = networkDevices(net: net)
        var lines = ["name,ip,fqdn,status,role,path"]
        for r in rows {
            let escName = r.name.replacingOccurrences(of: "\"", with: "\"\"")
            lines.append("\"\(escName)\",\(r.ip),\(r.fqdn),\(r.online ? "online" : "offline"),\(r.role),\(r.path)")
        }
        copyText(lines.joined(separator: "\n"), label: "exp_csv", toast: "Copied CSV")
    }

    func copyPeersJSON(net: RemoteNetwork) {
        let payload = networkDevices(net: net).map { r -> [String: Any] in
            [
                "name": r.name,
                "ip": r.ip,
                "fqdn": r.fqdn,
                "online": r.online,
                "role": r.role,
                "path": r.path,
            ]
        }
        if let data = try? JSONSerialization.data(withJSONObject: ["network": net.name, "dns_suffix": net.dns_suffix, "devices": payload], options: [.prettyPrinted, .sortedKeys]),
           let json = String(data: data, encoding: .utf8) {
            copyText(json, label: "exp_json", toast: "Copied JSON")
        }
    }

    func copyHostsSnippet(net: RemoteNetwork) {
        let rows = networkDevices(net: net).filter { !$0.ip.isEmpty }
        var lines = ["# Wirebeam: \(net.name)"]
        for r in rows {
            lines.append("\(r.ip)\t\(r.fqdn) \(r.name)")
        }
        copyText(lines.joined(separator: "\n"), label: "exp_hosts", toast: "Copied /etc/hosts snippet")
    }

    func copySSHConfig(net: RemoteNetwork) {
        var blocks = ["# Wirebeam SSH config — \(net.name)"]
        for p in net.peers {
            blocks.append("""
            Host \(p.name)
                HostName \(p.name).\(net.dns_suffix)
                # Mesh IP: \(p.ipv4)
            """)
        }
        if net.peers.isEmpty {
            blocks.append("# No peers in \(net.name) yet.")
        }
        copyText(blocks.joined(separator: "\n\n"), label: "exp_ssh", toast: "Copied ~/.ssh/config block")
    }

    private static func redactSecrets(in text: String) -> String {
        var out = text
        let patterns: [(String, String)] = [
            (#"(?i)(Bearer\s+)[A-Za-z0-9._\-]+"#, "$1[REDACTED]"),
            (#"wb_[A-Za-z0-9_\-]{6,}"#, "wb_[REDACTED]"),
            (#"(?i)("?(?:device_token|user_token|token|auth_key|secret)"?\s*[:=]\s*"?)[^"\s,&]+"#, "$1[REDACTED]"),
        ]
        for (pat, repl) in patterns {
            if let re = try? NSRegularExpression(pattern: pat) {
                out = re.stringByReplacingMatches(in: out, range: NSRange(out.startIndex..., in: out), withTemplate: repl)
            }
        }
        return out
    }

    private func tailFile(_ path: String, maxLines: Int = 200) -> String {
        guard let content = try? String(contentsOfFile: path, encoding: .utf8), !content.isEmpty else {
            return "(empty or unavailable)"
        }
        let lines = content.split(separator: "\n", omittingEmptySubsequences: false)
        let tail = lines.suffix(maxLines).joined(separator: "\n")
        return Self.redactSecrets(in: tail)
    }

    func buildRedactedDiagnostics() -> String {
        let iso = ISO8601DateFormatter().string(from: Date())
        let osVer = ProcessInfo.processInfo.operatingSystemVersionString
        var out: [String] = [
            "# Wirebeam Diagnostics Report",
            "generated_at: \(iso)",
            "app: \(appDisplayName) v\(currentVersion) (\(currentBuild))",
            "macos: \(osVer)",
            "connected: \(isConnected)",
            "system_tunnel: \(systemTunnelEnabled)",
            "active_exit_node: \(activeExitNodeId ?? "none")",
            "totals: tx=\(Self.formatBytes(totalTxBytes)) rx=\(Self.formatBytes(totalRxBytes)) relay=\(Self.formatBytes(totalRelayBytes))",
            "",
            "## Networks (\(networkItems.count))",
        ]
        for n in networkItems {
            out.append("- \(n.name) (*.\(n.dns_suffix)) connected=\(n.connected) self_ip=\(n.selfIp) mesh_ai=\(n.meshAiEnabled)")
            for p in n.peers {
                let st = n.stats[p.id]
                out.append("  - \(p.name) ip=\(p.ipv4) online=\(p.online) path=\(st?.path ?? "unknown") nat=\(p.nat_type ?? "unknown") exit=\(p.is_exit_node == true) tx=\(st?.tx_bytes ?? 0) rx=\(st?.rx_bytes ?? 0)")
            }
        }
        if let rep = netcheckReport {
            out.append("")
            out.append("## Last Netcheck")
            out.append("public_ip: \(rep.publicIp ?? "unknown") loc=\(rep.country ?? "-") colo=\(rep.colo ?? "-")")
            out.append("dns_ok: \(rep.dnsOk) (\(rep.dnsDetail))")
            out.append("paths: direct=\(rep.directCount) relay=\(rep.relayCount)")
            out.append("nat: \(rep.natSummary)")
        }
        out.append("")
        out.append("## Daemon Log (last 200 lines, redacted)")
        out.append(tailFile(daemonLogOut, maxLines: 200))
        out.append("")
        out.append("## Daemon Err (last 200 lines, redacted)")
        out.append(tailFile(daemonLogErr, maxLines: 200))
        return Self.redactSecrets(in: out.joined(separator: "\n"))
    }

    func copyDiagnostics() {
        let report = buildRedactedDiagnostics()
        copyText(report, label: "exp_diag", toast: "Copied redacted diagnostics")
    }

    func saveDiagnosticsFile() {
        let report = buildRedactedDiagnostics()
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "wirebeam-diagnostics.txt"
        panel.allowedContentTypes = [.plainText]
        if #available(macOS 14.0, *) {
            NSApp.activate()
        } else {
            NSApp.activate(ignoringOtherApps: true)
        }
        if panel.runModal() == .OK, let url = panel.url {
            do {
                try report.write(to: url, atomically: true, encoding: .utf8)
                showToast("Saved \(url.lastPathComponent)")
            } catch {
                showToast("Save failed")
                errorMessage = "Could not save diagnostics: \(error.localizedDescription)"
            }
        }
    }

    // MARK: - Share Port (HTTPS Tunnels)

    private func controlBaseURL(for networkId: String) -> String {
        let candidate = multiConfig?.networks.first(where: { $0.network_id == networkId })?.control_url
            ?? multiConfig?.control_url
            ?? config?.control_url
            ?? controlBase
        let cleaned = candidate.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        return cleaned.isEmpty ? controlBase : cleaned
    }

    private func bearerToken(for networkId: String) -> String? {
        if let tok = multiConfig?.networks.first(where: { $0.network_id == networkId })?.device_token, !tok.isEmpty {
            return tok
        }
        let vault = MacKeychain.loadVault()
        if let tok = vault.device_tokens[networkId], !tok.isEmpty {
            return tok
        }
        if config?.network_id == networkId, let tok = config?.device_token, !tok.isEmpty {
            return tok
        }
        if let utok = multiConfig?.user_token, !utok.isEmpty {
            return utok
        }
        if let utok = vault.user_token, !utok.isEmpty {
            return utok
        }
        return nil
    }

    private static func parseTunnelEntry(_ obj: [String: Any]) -> TunnelEntry? {
        guard let id = obj["id"] as? String else { return nil }
        let slug = (obj["slug"] as? String) ?? id
        let url = (obj["url"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        let port = (obj["target_port"] as? Int) ?? (obj["target_port"] as? Double).map(Int.init) ?? 0
        let host = (obj["target_host"] as? String) ?? "127.0.0.1"
        let scheme = (obj["target_scheme"] as? String) ?? "http"
        let mode = (obj["access_mode"] as? String) ?? "private"
        let label = obj["label"] as? String
        return TunnelEntry(id: id, slug: slug, url: url, targetPort: port, targetHost: host, targetScheme: scheme, accessMode: mode, label: label)
    }

    func loadTunnels(for net: RemoteNetwork) async {
        guard let netSeg = Self.urlPathSegment(net.id),
              let token = bearerToken(for: net.id) else {
            tunnelError = "No auth token found for \(net.name)."
            return
        }
        isLoadingTunnels = true
        tunnelError = nil
        defer { isLoadingTunnels = false }
        let url = "\(controlBaseURL(for: net.id))/v1/networks/\(netSeg)/tunnels"
        do {
            let json = try await getJSON(url: url, bearer: token)
            let arr = (json["tunnels"] as? [[String: Any]]) ?? []
            tunnelsByNetwork[net.id] = arr.compactMap(Self.parseTunnelEntry)
        } catch {
            tunnelError = error.localizedDescription
        }
    }

    func createTunnel(for net: RemoteNetwork, port: Int, isPublic: Bool) async {
        guard port >= 1 && port <= 65535 else {
            tunnelError = "Port must be between 1 and 65535."
            return
        }
        guard let netSeg = Self.urlPathSegment(net.id),
              let token = bearerToken(for: net.id) else {
            tunnelError = "No auth token found for \(net.name)."
            return
        }
        isCreatingTunnel = true
        tunnelError = nil
        defer { isCreatingTunnel = false }
        let url = "\(controlBaseURL(for: net.id))/v1/networks/\(netSeg)/tunnels"
        let body: [String: Any] = [
            "target_port": port,
            "target_host": "127.0.0.1",
            "target_scheme": "http",
            "access_mode": isPublic ? "public" : "private",
        ]
        do {
            let json = try await postJSON(url: url, body: body, bearer: token)
            if let tunObj = json["tunnel"] as? [String: Any],
               let entry = Self.parseTunnelEntry(tunObj) {
                if let tunUrl = entry.url {
                    copyText(tunUrl, label: "tun_new", toast: "Tunnel URL copied!")
                } else {
                    showToast("Tunnel created: \(entry.slug)")
                }
            }
            await loadTunnels(for: net)
        } catch {
            tunnelError = error.localizedDescription
        }
    }

    func deleteTunnel(for net: RemoteNetwork, tunnelId: String) async {
        guard let netSeg = Self.urlPathSegment(net.id),
              let tunSeg = Self.urlPathSegment(tunnelId),
              let token = bearerToken(for: net.id) else {
            tunnelError = "Missing auth token or tunnel ID."
            return
        }
        tunnelError = nil
        let url = "\(controlBaseURL(for: net.id))/v1/networks/\(netSeg)/tunnels/\(tunSeg)"
        do {
            _ = try await deleteJSON(url: url, bearer: token)
            showToast("Tunnel stopped")
            await loadTunnels(for: net)
        } catch {
            tunnelError = error.localizedDescription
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
        let allowedHost = allowedReleaseHost
        let redirectDelegate = ReleaseRedirectDelegate { nextURL in
            Self.isAllowedReleaseDownloadURL(nextURL, allowedHost: allowedHost)
        }
        let session = URLSession(configuration: .ephemeral, delegate: redirectDelegate, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        do {
            let (data, resp) = try await session.data(for: req)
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
                let graceHours = max(1, manifest.force_after_hours ?? 24)
                let deadline = firstSeen.addingTimeInterval(TimeInterval(graceHours * 3600))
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

    private func isAllowedReleaseDownloadURL(_ url: URL) -> Bool {
        Self.isAllowedReleaseDownloadURL(url, allowedHost: allowedReleaseHost)
    }

    nonisolated private static func isAllowedReleaseDownloadURL(_ url: URL, allowedHost: String) -> Bool {
        guard let scheme = url.scheme?.lowercased(),
              let host = url.host?.lowercased(),
              url.user == nil,
              url.password == nil else {
            return false
        }
        #if DEBUG
        if scheme == "http" && (host == "127.0.0.1" || host == "localhost" || host == "::1") {
            return true
        }
        #endif
        guard scheme == "https",
              (url.port == nil || url.port == 443),
              host == allowedHost,
              url.path.hasPrefix("/releases/") else {
            return false
        }
        return true
    }

    private static func codesignTeamIdentifier(of appURL: URL) -> String? {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
        proc.arguments = ["-dv", "--verbose=4", appURL.path]
        let errPipe = Pipe()
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = errPipe
        do {
            try proc.run()
            proc.waitUntilExit()
            guard proc.terminationStatus == 0 else { return nil }
            let output = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
            for line in output.split(separator: "\n") {
                if line.hasPrefix("TeamIdentifier=") {
                    let value = String(line.dropFirst("TeamIdentifier=".count)).trimmingCharacters(in: .whitespacesAndNewlines)
                    if value.isEmpty || value == "not set" {
                        return nil
                    }
                    return value
                }
            }
            return nil
        } catch {
            return nil
        }
    }

    private static func verifyAppBundleCodeSignature(extractedApp: URL, currentApp: URL) throws {
        let verifyProc = Process()
        verifyProc.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
        verifyProc.arguments = ["--verify", "--strict", "--deep", extractedApp.path]
        let errPipe = Pipe()
        verifyProc.standardOutput = FileHandle.nullDevice
        verifyProc.standardError = errPipe
        try verifyProc.run()
        verifyProc.waitUntilExit()
        guard verifyProc.terminationStatus == 0 else {
            let detail = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8)?
                .trimmingCharacters(in: .whitespacesAndNewlines) ?? "codesign verification failed"
            throw NSError(
                domain: "Wirebeam",
                code: 17,
                userInfo: [NSLocalizedDescriptionKey: "Update code signature verification failed: \(detail)"]
            )
        }
        if FileManager.default.fileExists(atPath: currentApp.path),
           let expectedTeam = codesignTeamIdentifier(of: currentApp) {
            guard let candidateTeam = codesignTeamIdentifier(of: extractedApp),
                  candidateTeam == expectedTeam else {
                throw NSError(
                    domain: "Wirebeam",
                    code: 18,
                    userInfo: [NSLocalizedDescriptionKey: "Update Team ID does not match the installed app."]
                )
            }
        }
    }

    func installUpdate() async {
        guard let manifest = availableUpdate,
              let target = manifest.targets[currentTargetKey()],
              let downloadURL = URL(string: target.url),
              isAllowedReleaseDownloadURL(downloadURL) else {
            errorMessage = "No compatible update package from an allowlisted HTTPS release origin was found."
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
            let allowedHost = allowedReleaseHost
            let redirectDelegate = ReleaseRedirectDelegate { nextURL in
                Self.isAllowedReleaseDownloadURL(nextURL, allowedHost: allowedHost)
            }
            let session = URLSession(configuration: .ephemeral, delegate: redirectDelegate, delegateQueue: nil)
            defer { session.finishTasksAndInvalidate() }
            let (data, resp) = try await session.data(for: req)
            guard let http = resp as? HTTPURLResponse, http.statusCode == 200 else {
                throw NSError(domain: "Wirebeam", code: 10, userInfo: [NSLocalizedDescriptionKey: "Failed to download update."])
            }
            let digest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
            guard digest.lowercased() == target.sha256.lowercased() else {
                throw NSError(domain: "Wirebeam", code: 11, userInfo: [NSLocalizedDescriptionKey: "Update checksum mismatch. Aborting."])
            }

            let bundledKey = (Bundle.main.infoDictionary?["WirebeamReleasePubkey"] as? String)?
                .trimmingCharacters(in: .whitespacesAndNewlines)
            #if DEBUG
            let allowCustomPubkey = ["1", "true", "TRUE"].contains(ProcessInfo.processInfo.environment["WIREBEAM_ALLOW_CUSTOM_PUBKEY"] ?? "")
            let allowUnsigned = ["1", "true", "TRUE"].contains(ProcessInfo.processInfo.environment["WIREBEAM_ALLOW_UNSIGNED_UPDATES"] ?? "")
            let envKey = ProcessInfo.processInfo.environment["WIREBEAM_RELEASE_PUBKEY"]?
                .trimmingCharacters(in: .whitespacesAndNewlines)
            let resolvedPubkey: String?
            if allowCustomPubkey {
                resolvedPubkey = (envKey?.isEmpty == false ? envKey : nil) ?? (bundledKey?.isEmpty == false ? bundledKey : nil)
            } else {
                resolvedPubkey = (bundledKey?.isEmpty == false ? bundledKey : nil) ?? (envKey?.isEmpty == false ? envKey : nil)
            }
            #else
            let allowUnsigned = false
            let resolvedPubkey: String? = (bundledKey?.isEmpty == false ? bundledKey : nil)
            #endif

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

            let destApp = Bundle.main.bundleURL.pathExtension == "app"
                ? Bundle.main.bundleURL
                : URL(fileURLWithPath: "/Applications/Wirebeam.app")
            try Self.verifyAppBundleCodeSignature(extractedApp: extractedApp, currentApp: destApp)

            updateStatus = "Installing..."
            let fm = FileManager.default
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
        var env = ProcessInfo.processInfo.environment
        env["WIREBEAM_CONFIG_DIR"] = configDir.path
        proc.environment = env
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
            guard let safeNetId = Self.urlPathSegment(netId) else {
                throw NSError(domain: "Wirebeam", code: 3, userInfo: [NSLocalizedDescriptionKey: "Invalid network identifier."])
            }
            let netName = (netObj["name"] as? String) ?? ""
            let netCidr = netObj["cidr_prefix"] as? String
            let dnsSuffix = (netObj["dns_suffix"] as? String) ?? "wirebeam.io"

            // 3. Register this Mac (append short suffix if hostname already exists)
            let baseName = sanitizedHostname()
            let regJSON = try await postJSON(
                url: "\(controlBase)/v1/networks/\(safeNetId)/nodes",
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
            if let safeNodeId = Self.urlPathSegment(nodeId) {
                _ = try? await patchJSON(
                    url: "\(controlBase)/v1/networks/\(safeNetId)/nodes/\(safeNodeId)",
                    body: ["approved": true],
                    bearer: userToken
                )
            }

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
            } else {
                await sendIpcCommand("down")
                guard syncConfigToSystemDaemon(clearExisting: true) else { return }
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
        var env = ProcessInfo.processInfo.environment
        env["WIREBEAM_CONFIG_DIR"] = configDir.path
        if isJoinToken {
            env["WIREBEAM_JOIN_TOKEN"] = rawKey
        } else {
            env["WIREBEAM_AUTH_KEY"] = rawKey
        }
        proc.environment = env
        proc.standardInput = FileHandle.nullDevice
        if isJoinToken {
            proc.arguments = [
                "login",
                "--name", sanitizedHostname()
            ]
        } else {
            proc.arguments = [
                "login",
                "--control-plane", controlBase,
                "--network", netId,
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
                } else {
                    await sendIpcCommand("down")
                    guard syncConfigToSystemDaemon(clearExisting: true) else { return }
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
                        peers: nPeers,
                        meshAiEnabled: n.state?.mesh_ai_enabled ?? false,
                        magicDnsEnabled: n.state?.magic_dns_enabled ?? true,
                        stats: n.connected ? (n.state?.stats ?? [:]) : [:]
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
                    peers: st.peers,
                    meshAiEnabled: st.mesh_ai_enabled ?? false,
                    magicDnsEnabled: st.magic_dns_enabled ?? true,
                    stats: st.stats ?? [:]
                ))
            }

            // Compute live TX/RX/Relay totals & sparkline history
            var sumTx: UInt64 = 0
            var sumRx: UInt64 = 0
            var sumRelay: UInt64 = 0
            for entry in localEntries where entry.connected {
                for st in entry.stats.values {
                    sumTx &+= st.tx_bytes ?? 0
                    sumRx &+= st.rx_bytes ?? 0
                    sumRelay &+= (st.relay_tx_bytes ?? 0) &+ (st.relay_rx_bytes ?? 0)
                }
            }
            let now = Date()
            if let prevTime = lastTrafficSampleAt {
                let dt = max(0.5, now.timeIntervalSince(prevTime))
                let txDelta = sumTx >= lastTotalTx ? Double(sumTx - lastTotalTx) : 0
                let rxDelta = sumRx >= lastTotalRx ? Double(sumRx - lastTotalRx) : 0
                txRateHistory.append((txDelta / dt) / 1024.0)
                rxRateHistory.append((rxDelta / dt) / 1024.0)
                if txRateHistory.count > 24 { txRateHistory.removeFirst(txRateHistory.count - 24) }
                if rxRateHistory.count > 24 { rxRateHistory.removeFirst(rxRateHistory.count - 24) }
            }
            lastTrafficSampleAt = now
            lastTotalTx = sumTx
            lastTotalRx = sumRx
            totalTxBytes = sumTx
            totalRxBytes = sumRx
            totalRelayBytes = sumRelay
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
                if let validBase = Self.validateControlURL(base),
                   let json = try? await getJSON(url: "\(validBase.absoluteString.trimmingCharacters(in: CharacterSet(charactersIn: "/")))/v1/networks", bearer: utok),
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
                            peers: local?.peers ?? [],
                            meshAiEnabled: local?.meshAiEnabled ?? false,
                            magicDnsEnabled: local?.magicDnsEnabled ?? true,
                            stats: local?.stats ?? [:]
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
                    let nextStats = isConn ? local.stats : [:]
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
                            peers: nextPeers,
                            meshAiEnabled: local.meshAiEnabled,
                            magicDnsEnabled: local.magicDnsEnabled,
                            stats: nextStats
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
                            peers: nextPeers,
                            meshAiEnabled: local.meshAiEnabled,
                            magicDnsEnabled: local.magicDnsEnabled,
                            stats: nextStats
                        )
                    } else {
                        copy.selfIp = nextIp
                        copy.selfName = nextName
                        copy.peers = nextPeers
                        copy.meshAiEnabled = local.meshAiEnabled
                        copy.magicDnsEnabled = local.magicDnsEnabled
                        copy.stats = nextStats
                    }
                } else {
                    copy.selfIp = ""
                    copy.peers = []
                    copy.stats = [:]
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
            guard let validBase = Self.validateControlURL(base) else {
                errorMessage = "Refusing authenticated request to insecure control_url."
                return
            }
            let baseStr = validBase.absoluteString.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            guard let safeNetId = Self.urlPathSegment(net.id) else {
                errorMessage = "Invalid network identifier."
                return
            }
            do {
                let regJSON = try await postJSON(
                    url: "\(baseStr)/v1/networks/\(safeNetId)/nodes",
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
                if let safeNodeId = Self.urlPathSegment(nodeId) {
                    _ = try? await patchJSON(
                        url: "\(baseStr)/v1/networks/\(safeNetId)/nodes/\(safeNodeId)",
                        body: ["approved": true],
                        bearer: utok
                    )
                }
                let newCfg = DeviceConfig(
                    control_url: baseStr,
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
                if systemTunnelEnabled && !syncConfigToSystemDaemon() {
                    return
                }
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

    nonisolated private static func sendIpcCommandSync(socketPath: String, cmd: String) -> Bool {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { close(fd) }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = socketPath.utf8CString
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
        _ = readIpcLine(fd: fd)
        return true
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

    private static func validateControlURL(_ raw: String) -> URL? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let components = URLComponents(string: trimmed),
              let scheme = components.scheme?.lowercased(),
              let host = components.host?.lowercased(),
              !host.isEmpty,
              components.user == nil,
              components.password == nil,
              let url = components.url else {
            return nil
        }
        if scheme == "https" {
            return url
        }
        if scheme == "http" && (host == "127.0.0.1" || host == "localhost" || host == "::1" || host == "[::1]") {
            return url
        }
        return nil
    }

    private static func urlPathSegment(_ raw: String) -> String? {
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-_"))
        guard !raw.isEmpty, raw.unicodeScalars.allSatisfy({ allowed.contains($0) }) else {
            return nil
        }
        return raw
    }

    private static func parseJSONResponse(data: Data, response: URLResponse) throws -> [String: Any] {
        guard let http = response as? HTTPURLResponse else {
            throw NSError(
                domain: "Wirebeam",
                code: 40,
                userInfo: [NSLocalizedDescriptionKey: "Invalid HTTP response from control plane."]
            )
        }
        let parsed = (try? JSONSerialization.jsonObject(with: data) as? [String: Any]) ?? [:]
        guard (200..<300).contains(http.statusCode) else {
            let msg = (parsed["error"] as? String) ?? "Request failed (HTTP \(http.statusCode))."
            throw NSError(
                domain: "Wirebeam",
                code: http.statusCode,
                userInfo: [NSLocalizedDescriptionKey: msg]
            )
        }
        return parsed
    }

    private func getJSON(url: String, bearer: String) async throws -> [String: Any] {
        guard let parsedURL = Self.validateControlURL(url) else {
            throw NSError(
                domain: "Wirebeam",
                code: 41,
                userInfo: [NSLocalizedDescriptionKey: "Refusing request to invalid or non-HTTPS control URL."]
            )
        }
        var req = URLRequest(url: parsedURL)
        req.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
        let (data, resp) = try await URLSession.shared.data(for: req)
        return try Self.parseJSONResponse(data: data, response: resp)
    }

    private func postJSON(url: String, body: [String: Any], bearer: String? = nil) async throws -> [String: Any] {
        guard let parsedURL = Self.validateControlURL(url) else {
            throw NSError(
                domain: "Wirebeam",
                code: 41,
                userInfo: [NSLocalizedDescriptionKey: "Refusing request to invalid or non-HTTPS control URL."]
            )
        }
        var req = URLRequest(url: parsedURL)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let bearer { req.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization") }
        req.httpBody = try JSONSerialization.data(withJSONObject: body)
        let (data, resp) = try await URLSession.shared.data(for: req)
        return try Self.parseJSONResponse(data: data, response: resp)
    }

    private func patchJSON(url: String, body: [String: Any], bearer: String) async throws -> [String: Any] {
        guard let parsedURL = Self.validateControlURL(url) else {
            throw NSError(
                domain: "Wirebeam",
                code: 41,
                userInfo: [NSLocalizedDescriptionKey: "Refusing request to invalid or non-HTTPS control URL."]
            )
        }
        var req = URLRequest(url: parsedURL)
        req.httpMethod = "PATCH"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
        req.httpBody = try JSONSerialization.data(withJSONObject: body)
        let (data, resp) = try await URLSession.shared.data(for: req)
        return try Self.parseJSONResponse(data: data, response: resp)
    }

    private func deleteJSON(url: String, bearer: String) async throws -> [String: Any] {
        guard let parsedURL = Self.validateControlURL(url) else {
            throw NSError(
                domain: "Wirebeam",
                code: 41,
                userInfo: [NSLocalizedDescriptionKey: "Refusing request to invalid or non-HTTPS control URL."]
            )
        }
        var req = URLRequest(url: parsedURL)
        req.httpMethod = "DELETE"
        req.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
        let (data, resp) = try await URLSession.shared.data(for: req)
        return try Self.parseJSONResponse(data: data, response: resp)
    }
}

// MARK: - SwiftUI Popover View (Split Rail Inspector)

private enum WirebeamPalette {
    static let emerald = Color(red: 0.204, green: 0.827, blue: 0.600)     // #34d399
    static let emeraldDeep = Color(red: 0.008, green: 0.173, blue: 0.133) // #022c22
    static let amber = Color(red: 0.984, green: 0.749, blue: 0.141)     // #fbbf24
    static let networkAccents: [Color] = [
        Color(red: 0.204, green: 0.827, blue: 0.600), // emerald
        Color(red: 0.220, green: 0.741, blue: 0.973), // sky
        Color(red: 0.655, green: 0.545, blue: 0.980), // violet
        Color(red: 0.984, green: 0.749, blue: 0.141), // amber
        Color(red: 0.133, green: 0.827, blue: 0.933), // cyan
        Color(red: 0.957, green: 0.447, blue: 0.714), // pink
    ]

    static func accent(for net: RemoteNetwork, index: Int) -> Color {
        if let idx = Optional(index), !networkAccents.isEmpty {
            return networkAccents[idx % networkAccents.count]
        }
        return emerald
    }

    static func monogram(for name: String) -> String {
        if let ch = name.first(where: { $0.isLetter || $0.isNumber }) {
            return String(ch).uppercased()
        }
        return "N"
    }
}

struct MenuBarContentView: View {
    @ObservedObject var model: WirebeamModel
    var onQuit: () -> Void

    private enum InspectorMode {
        case network
        case tools
        case tunnels
    }

    @State private var selectedNetworkId: String = ""
    @State private var inspectorMode: InspectorMode = .network
    @State private var showSearch = false
    @State private var searchQuery = ""
    @State private var onlineOnly = false
    @State private var sharePortInput = "3000"
    @State private var shareIsPublic = false

    private var activeNetworkIndex: Int {
        if let idx = model.networkItems.firstIndex(where: { $0.id == selectedNetworkId }) {
            return idx
        }
        return 0
    }

    private var activeNetwork: RemoteNetwork? {
        guard !model.networkItems.isEmpty else { return nil }
        return model.networkItems[activeNetworkIndex]
    }

    var body: some View {
        Group {
            if let cfg = model.config {
                splitRailView(cfg: cfg)
            } else {
                onboardingView
            }
        }
        .onChange(of: model.networkItems.map(\.id)) { _, ids in
            if !ids.contains(selectedNetworkId), let first = ids.first {
                selectedNetworkId = first
            }
        }
    }

    // MARK: - Split Rail View (Signed In)

    private func splitRailView(cfg: DeviceConfig) -> some View {
        HStack(spacing: 0) {
            leftRail
            Divider()
                .opacity(0.6)
            ZStack(alignment: .bottom) {
                Group {
                    switch inspectorMode {
                    case .network:
                        inspectorPane(cfg: cfg)
                    case .tools:
                        toolsPane
                    case .tunnels:
                        tunnelsPane
                    }
                }
                if let toast = model.toastMessage {
                    Text(toast)
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundColor(WirebeamPalette.emeraldDeep)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 5)
                        .background(
                            Capsule()
                                .fill(WirebeamPalette.emerald.opacity(0.95))
                        )
                        .shadow(color: .black.opacity(0.28), radius: 8, x: 0, y: 3)
                        .padding(.bottom, 42)
                        .transition(.move(edge: .bottom).combined(with: .opacity))
                        .allowsHitTesting(false)
                }
            }
            .animation(.easeInOut(duration: 0.16), value: model.toastMessage)
            .frame(width: 354)
            .frame(maxHeight: .infinity)
        }
        .frame(width: 420, height: 404)
    }

    private var leftRail: some View {
        VStack(spacing: 10) {
            // Master Power Button
            Button {
                model.toggleConnection(!model.isConnected)
            } label: {
                ZStack {
                    RoundedRectangle(cornerRadius: 11, style: .continuous)
                        .fill(model.isConnected ? WirebeamPalette.emerald : Color.primary.opacity(0.14))
                        .frame(width: 38, height: 38)
                        .shadow(
                            color: model.isConnected ? WirebeamPalette.emerald.opacity(0.35) : .clear,
                            radius: 8, x: 0, y: 0
                        )
                    Image(systemName: "power")
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundColor(model.isConnected ? WirebeamPalette.emeraldDeep : .secondary)
                }
            }
            .buttonStyle(.plain)
            .help(model.isConnected ? "Disconnect all networks" : "Connect to Wirebeam")

            Divider()
                .frame(width: 28)
                .opacity(0.7)

            // Network Monogram Rail
            ScrollView(.vertical, showsIndicators: false) {
                VStack(spacing: 9) {
                    ForEach(Array(model.networkItems.enumerated()), id: \.element.id) { idx, net in
                        let accent = WirebeamPalette.accent(for: net, index: idx)
                        let isSelected = inspectorMode == .network && activeNetwork?.id == net.id
                        let isLive = model.isConnected && net.connected

                        Button {
                            withAnimation(.easeInOut(duration: 0.14)) {
                                selectedNetworkId = net.id
                                inspectorMode = .network
                            }
                        } label: {
                            ZStack(alignment: .bottomTrailing) {
                                RoundedRectangle(cornerRadius: 11, style: .continuous)
                                    .fill(isSelected ? Color.primary.opacity(0.12) : Color.primary.opacity(0.055))
                                    .frame(width: 42, height: 42)
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 11, style: .continuous)
                                            .strokeBorder(
                                                isSelected
                                                    ? (isLive ? accent : Color.primary.opacity(0.28))
                                                    : Color.clear,
                                                lineWidth: 1.5
                                            )
                                    )
                                    .overlay(
                                        Text(WirebeamPalette.monogram(for: net.name))
                                            .font(.system(size: 15, weight: .bold, design: .rounded))
                                            .foregroundColor(isSelected ? .primary : .secondary)
                                    )

                                Circle()
                                    .fill(isLive ? accent : Color.secondary.opacity(0.45))
                                    .frame(width: 10, height: 10)
                                    .overlay(
                                        Circle()
                                            .stroke(Color(nsColor: .windowBackgroundColor), lineWidth: 1.8)
                                    )
                                    .offset(x: 2, y: 2)
                            }
                            .frame(width: 46, height: 46)
                        }
                        .buttonStyle(.plain)
                        .help("\(net.name) · \(isLive ? "Connected" : "Disconnected")")
                    }
                }
                .padding(.vertical, 2)
            }

            Spacer(minLength: 4)

            Divider()
                .frame(width: 28)
                .opacity(0.55)

            // Power Tool Mode Buttons
            VStack(spacing: 6) {
                Button {
                    withAnimation(.easeInOut(duration: 0.14)) {
                        inspectorMode = (inspectorMode == .tools) ? .network : .tools
                        if inspectorMode == .tools {
                            if model.pingTarget.isEmpty, let p = activeNetwork?.peers.first {
                                model.pingTarget = p.ipv4
                            }
                            if model.portCheckTarget.isEmpty, let p = activeNetwork?.peers.first {
                                model.portCheckTarget = p.ipv4
                            }
                        }
                    }
                } label: {
                    Image(systemName: "stethoscope")
                        .font(.system(size: 13.5, weight: .medium))
                        .foregroundColor(inspectorMode == .tools ? WirebeamPalette.emeraldDeep : .secondary)
                        .frame(width: 32, height: 32)
                        .background(
                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .fill(inspectorMode == .tools ? WirebeamPalette.emerald : Color.primary.opacity(0.05))
                        )
                }
                .buttonStyle(.plain)
                .help("Tools & Diagnostics")

                Button {
                    withAnimation(.easeInOut(duration: 0.14)) {
                        inspectorMode = (inspectorMode == .tunnels) ? .network : .tunnels
                    }
                    if inspectorMode == .tunnels, let net = activeNetwork {
                        Task { await model.loadTunnels(for: net) }
                    }
                } label: {
                    Image(systemName: "link")
                        .font(.system(size: 13.5, weight: .medium))
                        .foregroundColor(inspectorMode == .tunnels ? WirebeamPalette.emeraldDeep : .secondary)
                        .frame(width: 32, height: 32)
                        .background(
                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .fill(inspectorMode == .tunnels ? WirebeamPalette.emerald : Color.primary.opacity(0.05))
                        )
                }
                .buttonStyle(.plain)
                .help("Share Port (HTTPS Tunnels)")
            }

            Divider()
                .frame(width: 28)
                .opacity(0.55)

            // Bottom Rail Utility Buttons
            VStack(spacing: 6) {
                Button {
                    model.openConsole()
                } label: {
                    Image(systemName: "arrow.up.right.square")
                        .font(.system(size: 13.5, weight: .medium))
                        .foregroundColor(.secondary)
                        .frame(width: 32, height: 28)
                        .background(
                            RoundedRectangle(cornerRadius: 7, style: .continuous)
                                .fill(Color.primary.opacity(0.04))
                        )
                }
                .buttonStyle(.plain)
                .help("Open Console")

                Button {
                    model.signOut()
                } label: {
                    Image(systemName: "rectangle.portrait.and.arrow.right")
                        .font(.system(size: 13, weight: .medium))
                        .foregroundColor(.secondary)
                        .frame(width: 32, height: 28)
                        .background(
                            RoundedRectangle(cornerRadius: 7, style: .continuous)
                                .fill(Color.primary.opacity(0.04))
                        )
                }
                .buttonStyle(.plain)
                .help("Sign Out")
            }
        }
        .padding(.vertical, 12)
        .frame(width: 66)
        .frame(maxHeight: .infinity)
        .background(Color.primary.opacity(0.055))
    }

    // MARK: - Network Inspector Pane

    private func filteredPeers(for net: RemoteNetwork) -> [PeerInfo] {
        let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return net.peers.filter { peer in
            if onlineOnly && !peer.online { return false }
            if q.isEmpty { return true }
            let tagsMatch = (peer.tags ?? []).contains(where: { $0.lowercased().contains(q) })
            return peer.name.lowercased().contains(q)
                || peer.ipv4.lowercased().contains(q)
                || tagsMatch
        }
    }

    private func inspectorPane(cfg: DeviceConfig) -> some View {
        VStack(spacing: 0) {
            if let net = activeNetwork {
                let accent = WirebeamPalette.accent(for: net, index: activeNetworkIndex)
                let isLive = model.isConnected && net.connected
                let visiblePeers = filteredPeers(for: net)

                // Header
                HStack(alignment: .center, spacing: 6) {
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text(net.name)
                                .font(.system(size: 15.5, weight: .semibold))
                                .lineLimit(1)
                            Circle()
                                .fill(isLive ? accent : Color.secondary.opacity(0.4))
                                .frame(width: 7, height: 7)
                        }
                        Text("*.\(net.dns_suffix)")
                            .font(.system(size: 10.5, design: .monospaced))
                            .foregroundColor(.secondary)
                            .lineLimit(1)
                    }

                    Spacer(minLength: 4)

                    // Search Toggle (Cmd+K)
                    Button {
                        withAnimation(.easeInOut(duration: 0.14)) {
                            showSearch.toggle()
                            if !showSearch {
                                searchQuery = ""
                                onlineOnly = false
                            }
                        }
                    } label: {
                        Image(systemName: "magnifyingglass")
                            .font(.system(size: 11.5, weight: .medium))
                            .foregroundColor(showSearch ? WirebeamPalette.emerald : .secondary)
                            .frame(width: 24, height: 24)
                            .background(
                                RoundedRectangle(cornerRadius: 6, style: .continuous)
                                    .fill(showSearch ? WirebeamPalette.emerald.opacity(0.16) : Color.primary.opacity(0.05))
                            )
                    }
                    .buttonStyle(.plain)
                    .keyboardShortcut("k", modifiers: .command)
                    .help("Filter devices (⌘K)")

                    // Export & Diagnostics Menu
                    Menu {
                        Menu("Copy All Peers") {
                            Button("Markdown Table") { model.copyPeersMarkdown(net: net) }
                            Button("CSV") { model.copyPeersCSV(net: net) }
                            Button("JSON") { model.copyPeersJSON(net: net) }
                            Button("/etc/hosts Snippet") { model.copyHostsSnippet(net: net) }
                        }
                        Button("Copy ~/.ssh/config Block") { model.copySSHConfig(net: net) }
                        Divider()
                        Button("Copy Diagnostics Report") { model.copyDiagnostics() }
                        Button("Save Diagnostics…") { model.saveDiagnosticsFile() }
                        Divider()
                        Button("Run Netcheck") {
                            inspectorMode = .tools
                            Task { await model.runNetcheck(activeNet: net) }
                        }
                        Button("Share Local Port…") {
                            inspectorMode = .tunnels
                            Task { await model.loadTunnels(for: net) }
                        }
                    } label: {
                        Image(systemName: "ellipsis")
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundColor(.secondary)
                            .frame(width: 24, height: 24)
                            .background(
                                RoundedRectangle(cornerRadius: 6, style: .continuous)
                                    .fill(Color.primary.opacity(0.05))
                            )
                    }
                    .menuStyle(.borderlessButton)
                    .menuIndicator(.hidden)
                    .frame(width: 24, height: 24)
                    .help("Export & network actions")

                    if model.togglingNetworkId == net.id {
                        ProgressView()
                            .controlSize(.small)
                            .frame(width: 32, height: 18)
                    } else {
                        Toggle("", isOn: Binding(
                            get: { isLive },
                            set: { _ in
                                Task { await model.toggleNetwork(net) }
                            }
                        ))
                        .toggleStyle(.switch)
                        .controlSize(.small)
                        .labelsHidden()
                        .tint(accent)
                        .disabled(model.togglingNetworkId != nil)
                        .help(isLive ? "Disconnect \(net.name)" : "Connect \(net.name)")
                    }
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 12)

                // Collapsible Search Bar
                if showSearch {
                    HStack(spacing: 6) {
                        Image(systemName: "magnifyingglass")
                            .font(.system(size: 10.5))
                            .foregroundColor(.secondary)
                        TextField("Filter name, IP, tag…", text: $searchQuery)
                            .textFieldStyle(.plain)
                            .font(.system(size: 11.5))
                        Button {
                            onlineOnly.toggle()
                        } label: {
                            Text("Online")
                                .font(.system(size: 9.5, weight: .semibold))
                                .foregroundColor(onlineOnly ? WirebeamPalette.emeraldDeep : .secondary)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(
                                    Capsule()
                                        .fill(onlineOnly ? WirebeamPalette.emerald : Color.primary.opacity(0.08))
                                )
                        }
                        .buttonStyle(.plain)
                        if !searchQuery.isEmpty {
                            Button {
                                searchQuery = ""
                            } label: {
                                Image(systemName: "xmark.circle.fill")
                                    .font(.system(size: 11))
                                    .foregroundColor(.secondary)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .background(Color.primary.opacity(0.06))
                    .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                    .padding(.horizontal, 14)
                    .padding(.bottom, 10)
                }

                Divider()
                    .opacity(0.6)

                // Scrollable Inspector Body
                ScrollView(.vertical, showsIndicators: true) {
                    VStack(alignment: .leading, spacing: 11) {
                        statusBanners

                        // Wirebeam AI Quick Copy Strip (only when enabled on network)
                        if net.meshAiEnabled {
                            let aiUrl = "http://ai.\(net.dns_suffix)/v1"
                            HStack(spacing: 8) {
                                Image(systemName: "sparkles")
                                    .font(.system(size: 11, weight: .semibold))
                                    .foregroundColor(Color(red: 0.655, green: 0.545, blue: 0.980))
                                VStack(alignment: .leading, spacing: 1) {
                                    Text("Wirebeam AI")
                                        .font(.system(size: 11, weight: .semibold))
                                    Text(aiUrl)
                                        .font(.system(size: 9.5, design: .monospaced))
                                        .foregroundColor(.secondary)
                                        .lineLimit(1)
                                }
                                Spacer()
                                Button {
                                    model.copyText(aiUrl, label: "ai_\(net.id)", toast: "Copied AI Base URL")
                                } label: {
                                    Text(model.copiedLabel == "ai_\(net.id)" ? "Copied" : "Copy URL")
                                        .font(.system(size: 10, weight: .semibold))
                                        .padding(.horizontal, 8)
                                        .padding(.vertical, 3.5)
                                        .background(
                                            RoundedRectangle(cornerRadius: 6, style: .continuous)
                                                .fill(Color(red: 0.655, green: 0.545, blue: 0.980).opacity(0.20))
                                        )
                                }
                                .buttonStyle(.plain)
                            }
                            .padding(9)
                            .background(
                                RoundedRectangle(cornerRadius: 10, style: .continuous)
                                    .fill(Color(red: 0.655, green: 0.545, blue: 0.980).opacity(0.10))
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 10, style: .continuous)
                                    .strokeBorder(Color(red: 0.655, green: 0.545, blue: 0.980).opacity(0.28), lineWidth: 1)
                            )
                        }

                        // Highlighted This Mac Card
                        thisMacCard(cfg: cfg, net: net, accent: accent, isLive: isLive)

                        // Peers Section
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Text("PEERS (\(visiblePeers.count)\(visiblePeers.count != net.peers.count ? "/\(net.peers.count)" : ""))")
                                    .font(.system(size: 10, weight: .semibold))
                                    .foregroundColor(.secondary)
                                Spacer()
                                if isLive && !net.peers.isEmpty {
                                    Text("Right-click or ⋯ for tools")
                                        .font(.system(size: 9.5))
                                        .foregroundColor(.secondary.opacity(0.75))
                                }
                            }
                            .padding(.horizontal, 2)

                            if !isLive {
                                HStack(spacing: 8) {
                                    Image(systemName: "pause.circle")
                                        .font(.system(size: 12))
                                        .foregroundColor(.secondary)
                                    Text("Network is disconnected")
                                        .font(.system(size: 11.5))
                                        .foregroundColor(.secondary)
                                }
                                .frame(maxWidth: .infinity, alignment: .center)
                                .padding(.vertical, 16)
                                .padding(.horizontal, 12)
                                .background(
                                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                                        .fill(Color.primary.opacity(0.04))
                                )
                                .overlay(
                                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                                        .strokeBorder(style: StrokeStyle(lineWidth: 1, dash: [4, 3]))
                                        .foregroundColor(Color.primary.opacity(0.14))
                                )
                            } else if net.peers.isEmpty {
                                Text("No other devices in \(net.name) yet.")
                                    .font(.system(size: 11.5))
                                    .foregroundColor(.secondary)
                                    .frame(maxWidth: .infinity, alignment: .center)
                                    .padding(.vertical, 18)
                                    .padding(.horizontal, 12)
                                    .background(
                                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                                            .fill(Color.primary.opacity(0.035))
                                    )
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                                            .strokeBorder(style: StrokeStyle(lineWidth: 1, dash: [4, 3]))
                                            .foregroundColor(Color.primary.opacity(0.14))
                                    )
                            } else if visiblePeers.isEmpty {
                                Text("No matching peers.")
                                    .font(.system(size: 11.5))
                                    .foregroundColor(.secondary)
                                    .frame(maxWidth: .infinity, alignment: .center)
                                    .padding(.vertical, 14)
                            } else {
                                VStack(spacing: 6) {
                                    ForEach(visiblePeers) { peer in
                                        peerRow(peer: peer, net: net, accent: accent)
                                    }
                                }
                            }
                        }

                        // Exit Node Selector (Static IP egress)
                        exitNodeSection
                    }
                    .padding(14)
                }
            } else {
                VStack(spacing: 10) {
                    statusBanners
                    Spacer()
                    Text("No networks available")
                        .font(.system(size: 12.5))
                        .foregroundColor(.secondary)
                    Spacer()
                }
                .padding(16)
            }

            Divider()
                .opacity(0.6)

            // Bottom Status Bar
            bottomBar
        }
    }

    private func thisMacCard(cfg: DeviceConfig, net: RemoteNetwork, accent: Color, isLive: Bool) -> some View {
        let thisName = net.selfName.isEmpty ? cfg.node_name : net.selfName
        let thisIp = net.selfIp.isEmpty
            ? (model.liveSelfIp ?? (cfg.ipv4_cidr.split(separator: "/").first.map(String.init) ?? cfg.ipv4_cidr))
            : net.selfIp
        let ipLabel = "self_\(net.id)"
        let dnsLabel = "selfdns_\(net.id)"
        let fqdn = "\(thisName).\(net.dns_suffix)"
        let ipCopied = model.copiedLabel == ipLabel
        let dnsCopied = model.copiedLabel == dnsLabel

        return HStack(spacing: 10) {
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(Color.primary.opacity(0.08))
                .frame(width: 28, height: 28)
                .overlay(
                    Image(systemName: "laptopcomputer")
                        .font(.system(size: 13, weight: .medium))
                        .foregroundColor(isLive ? WirebeamPalette.emerald : .secondary)
                )

            VStack(alignment: .leading, spacing: 1.5) {
                Text(thisName)
                    .font(.system(size: 12.5, weight: .semibold))
                    .lineLimit(1)
                    .truncationMode(.tail)

                Button {
                    model.copyText(fqdn, label: dnsLabel, toast: "Copied \(fqdn)")
                } label: {
                    Text(dnsCopied ? "Copied DNS!" : "This Mac · Copy DNS")
                        .font(.system(size: 10, weight: .medium))
                        .foregroundColor(dnsCopied ? WirebeamPalette.emerald : .secondary)
                }
                .buttonStyle(.borderless)
                .help("Copy \(fqdn)")
            }

            Spacer(minLength: 6)

            Button {
                model.copyText(thisIp, label: ipLabel)
            } label: {
                Text(ipCopied ? "Copied" : thisIp)
                    .font(.system(size: 11, weight: .medium, design: .monospaced))
                    .foregroundColor(ipCopied ? WirebeamPalette.emerald : .primary)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(
                        RoundedRectangle(cornerRadius: 7, style: .continuous)
                            .fill(Color(nsColor: .windowBackgroundColor).opacity(0.75))
                    )
            }
            .buttonStyle(.plain)
            .help("Copy IP \(thisIp)")
        }
        .padding(10)
        .background(
            RoundedRectangle(cornerRadius: 11, style: .continuous)
                .fill(isLive ? WirebeamPalette.emerald.opacity(0.12) : Color.primary.opacity(0.045))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 11, style: .continuous)
                .strokeBorder(
                    isLive ? WirebeamPalette.emerald.opacity(0.32) : Color.primary.opacity(0.09),
                    lineWidth: 1
                )
        )
    }

    @ViewBuilder
    private func peerMenuItems(peer: PeerInfo, net: RemoteNetwork) -> some View {
        let fqdn = "\(peer.name).\(net.dns_suffix)"
        Button("Copy IP (\(peer.ipv4))") {
            model.copyText(peer.ipv4, label: "\(net.id)_\(peer.id)")
        }
        if peer.is_exit_node == true, let egress = peer.egress_ip, !egress.isEmpty {
            Button("Copy Exit IP (\(egress))") {
                model.copyText(egress, label: "exit_\(peer.id)", toast: "Copied exit IP \(egress)")
            }
        }
        Button("Copy BeamDNS") {
            model.copyText(fqdn, label: "peerdns_\(net.id)_\(peer.id)", toast: "Copied \(fqdn)")
        }
        Button("Copy SSH Command") {
            model.copyText("ssh \(fqdn)", label: "ssh_\(peer.id)", toast: "Copied ssh \(fqdn)")
        }
        Button("Open SSH") {
            model.openSSH(host: fqdn)
        }
        Button("Open in Browser") {
            model.openInBrowser("http://\(fqdn)")
        }
        Divider()
        Button("Ping \(peer.name)") {
            inspectorMode = .tools
            model.runPing(host: peer.ipv4)
        }
        Button("Check Ports (22, 80, 443, 5432)") {
            inspectorMode = .tools
            model.runPortCheck(host: peer.ipv4, ports: [22, 80, 443, 5432])
        }
    }

    private func peerRow(peer: PeerInfo, net: RemoteNetwork, accent: Color) -> some View {
        let ipLabel = "\(net.id)_\(peer.id)"
        let dnsLabel = "peerdns_\(net.id)_\(peer.id)"
        let fqdn = "\(peer.name).\(net.dns_suffix)"
        let ipCopied = model.copiedLabel == ipLabel
        let dnsCopied = model.copiedLabel == dnsLabel
        let pathMode = net.stats[peer.id]?.path?.lowercased()

        return HStack(spacing: 8) {
            Image(systemName: "server.rack")
                .font(.system(size: 12, weight: .medium))
                .foregroundColor(peer.online ? accent : .secondary.opacity(0.6))
                .frame(width: 18, alignment: .center)

            VStack(alignment: .leading, spacing: 1.5) {
                HStack(spacing: 5) {
                    Text(peer.name)
                        .font(.system(size: 12, weight: .medium))
                        .foregroundColor(peer.online ? .primary : .secondary)
                        .lineLimit(1)
                        .truncationMode(.tail)

                    if peer.is_exit_node == true {
                        if let egress = peer.egress_ip, !egress.isEmpty {
                            let exitCopied = model.copiedLabel == "exit_\(peer.id)"
                            Button {
                                model.copyText(egress, label: "exit_\(peer.id)", toast: "Copied exit IP \(egress)")
                            } label: {
                                Text(exitCopied ? "Copied" : "EXIT")
                                    .font(.system(size: 8.5, weight: .bold))
                                    .foregroundColor(exitCopied ? WirebeamPalette.emerald : WirebeamPalette.amber)
                                    .padding(.horizontal, 4.5)
                                    .padding(.vertical, 1)
                                    .background(
                                        RoundedRectangle(cornerRadius: 4, style: .continuous)
                                            .fill((exitCopied ? WirebeamPalette.emerald : WirebeamPalette.amber).opacity(0.16))
                                    )
                            }
                            .buttonStyle(.plain)
                            .help("Exit Node · \(egress) — Click to copy exit IP")
                        } else {
                            Text("EXIT")
                                .font(.system(size: 8.5, weight: .bold))
                                .foregroundColor(WirebeamPalette.amber)
                                .padding(.horizontal, 4.5)
                                .padding(.vertical, 1)
                                .background(
                                    RoundedRectangle(cornerRadius: 4, style: .continuous)
                                        .fill(WirebeamPalette.amber.opacity(0.16))
                                )
                                .help("Exit Node (static IP egress)")
                        }
                    }
                }

                if peer.online {
                    HStack(spacing: 4) {
                        Text("Online")
                            .font(.system(size: 10))
                            .foregroundColor(.green)
                        if let pathMode, pathMode == "direct" || pathMode == "relay" {
                            Text("·")
                                .font(.system(size: 10))
                                .foregroundColor(.secondary)
                            Text(pathMode == "direct" ? "Direct" : "Relay")
                                .font(.system(size: 10, weight: .medium))
                                .foregroundColor(pathMode == "direct" ? WirebeamPalette.emerald : WirebeamPalette.amber)
                                .help(pathMode == "direct"
                                    ? "Direct peer-to-peer WireGuard connection"
                                    : "Routed via encrypted TURN relay (or idle fallback)")
                        }
                        Text("·")
                            .font(.system(size: 10))
                            .foregroundColor(.secondary)
                        Button {
                            model.copyText(fqdn, label: dnsLabel, toast: "Copied \(fqdn)")
                        } label: {
                            Text(dnsCopied ? "Copied DNS!" : "Copy DNS")
                                .font(.system(size: 10))
                                .foregroundColor(dnsCopied ? WirebeamPalette.emerald : .secondary)
                        }
                        .buttonStyle(.borderless)
                        .help("Copy \(fqdn)")
                    }
                } else {
                    Text("Offline")
                        .font(.system(size: 10))
                        .foregroundColor(.secondary)
                }
            }

            Spacer(minLength: 4)

            Button {
                model.copyText(peer.ipv4, label: ipLabel)
            } label: {
                Text(ipCopied ? "Copied" : peer.ipv4)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundColor(ipCopied ? WirebeamPalette.emerald : .primary)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 3.5)
                    .background(
                        RoundedRectangle(cornerRadius: 6, style: .continuous)
                            .fill(Color.primary.opacity(0.08))
                    )
            }
            .buttonStyle(.plain)
            .help("Copy IP \(peer.ipv4)")

            Menu {
                peerMenuItems(peer: peer, net: net)
            } label: {
                Image(systemName: "ellipsis")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundColor(.secondary)
                    .frame(width: 20, height: 22)
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .frame(width: 20, height: 22)
            .help("Peer actions")
        }
        .padding(.horizontal, 9)
        .padding(.vertical, 7.5)
        .background(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .fill(Color.primary.opacity(0.045))
        )
        .contextMenu {
            peerMenuItems(peer: peer, net: net)
        }
    }

    private func clientPickerMenu(onSelect: @escaping (String) -> Void) -> some View {
        let connectedNets = model.networkItems.filter { $0.connected && (!$0.peers.isEmpty || !$0.selfIp.isEmpty) }
        return Menu {
            if !connectedNets.isEmpty {
                ForEach(connectedNets) { net in
                    Section(net.name) {
                        ForEach(net.peers) { p in
                            Button("\(p.online ? "●" : "○") \(p.name) (\(p.ipv4))") {
                                onSelect(p.ipv4)
                            }
                        }
                        if !net.selfIp.isEmpty {
                            let me = net.selfName.isEmpty ? "This Mac" : net.selfName
                            Button("● \(me) (You · \(net.selfIp))") {
                                onSelect(net.selfIp)
                            }
                        }
                    }
                }
                Divider()
            }
            Section("External") {
                Button("Cloudflare (1.1.1.1)") { onSelect("1.1.1.1") }
                Button("Google (8.8.8.8)") { onSelect("8.8.8.8") }
            }
        } label: {
            Text("Clients")
                .font(.system(size: 10.5, weight: .medium))
                .foregroundColor(.primary.opacity(0.9))
        }
        .menuStyle(.borderlessButton)
        .menuIndicator(.visible)
        .fixedSize()
        .help("Select a client to run immediately")
    }

    // MARK: - Tools & Diagnostics Pane

    private var toolsPane: some View {
        VStack(spacing: 0) {
            HStack(spacing: 8) {
                VStack(alignment: .leading, spacing: 1) {
                    Text("Tools & Diagnostics")
                        .font(.system(size: 15, weight: .semibold))
                    Text(activeNetwork.map { "Active: \($0.name)" } ?? "Mesh utilities")
                        .font(.system(size: 10.5))
                        .foregroundColor(.secondary)
                }
                Spacer()
                Button {
                    withAnimation(.easeInOut(duration: 0.14)) {
                        inspectorMode = .network
                    }
                } label: {
                    Text("Done")
                        .font(.system(size: 11, weight: .medium))
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 12)

            Divider().opacity(0.6)

            ScrollView(.vertical, showsIndicators: true) {
                VStack(alignment: .leading, spacing: 10) {
                    // Netcheck / NAT Doctor
                    VStack(alignment: .leading, spacing: 7) {
                        HStack {
                            Label("Netcheck & NAT Doctor", systemImage: "waveform.path.ecg")
                                .font(.system(size: 11.5, weight: .semibold))
                            Spacer()
                            Button {
                                Task { await model.runNetcheck(activeNet: activeNetwork) }
                            } label: {
                                if model.netcheckRunning {
                                    ProgressView().controlSize(.mini)
                                } else {
                                    Text(model.netcheckReport == nil ? "Run" : "Re-run")
                                        .font(.system(size: 10.5, weight: .semibold))
                                }
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.mini)
                            .disabled(model.netcheckRunning)
                        }

                        if let rep = model.netcheckReport {
                            VStack(alignment: .leading, spacing: 4) {
                                diagRow("Egress", rep.publicIp.map { ip in
                                    let meta = [rep.country, rep.colo].compactMap { $0 }.joined(separator: " · ")
                                    return meta.isEmpty ? ip : "\(ip) (\(meta))"
                                } ?? "Unavailable")
                                diagRow("BeamDNS", rep.dnsOk ? "OK · \(rep.dnsDetail)" : "Failed · \(rep.dnsDetail)", ok: rep.dnsOk)
                                diagRow("Paths", "\(rep.directCount) direct · \(rep.relayCount) relay")
                                diagRow("NAT", rep.natSummary)
                                diagRow("Exit Node", rep.exitNodeLabel)
                            }
                            .font(.system(size: 10.5))
                        } else {
                            Text("Checks public egress IP, Cloudflare colo, BeamDNS resolution, peer paths, and NAT status.")
                                .font(.system(size: 10.5))
                                .foregroundColor(.secondary)
                        }
                    }
                    .padding(10)
                    .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(Color.primary.opacity(0.045)))

                    // Live Ping Card
                    VStack(alignment: .leading, spacing: 7) {
                        HStack {
                            Label("Live Ping", systemImage: "dot.radiowaves.left.and.right")
                                .font(.system(size: 11.5, weight: .semibold))
                            Spacer()
                            clientPickerMenu { host in
                                model.pingTarget = host
                                model.runPing(host: host)
                            }
                        }

                        HStack(spacing: 6) {
                            TextField("IP or hostname", text: $model.pingTarget)
                                .textFieldStyle(.roundedBorder)
                                .controlSize(.small)
                                .font(.system(size: 11, design: .monospaced))
                                .onSubmit { model.runPing(host: model.pingTarget) }
                            Button {
                                model.runPing(host: model.pingTarget)
                            } label: {
                                Text(model.pingRunning ? "…" : "Ping")
                                    .font(.system(size: 10.5, weight: .semibold))
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .disabled(model.pingRunning)
                        }

                        if !model.pingSamples.isEmpty {
                            let maxVal = max(model.pingSamples.max() ?? 1, 1)
                            HStack(alignment: .bottom, spacing: 5) {
                                ForEach(Array(model.pingSamples.enumerated()), id: \.offset) { _, ms in
                                    VStack(spacing: 2) {
                                        RoundedRectangle(cornerRadius: 3, style: .continuous)
                                            .fill(WirebeamPalette.emerald)
                                            .frame(height: max(6, CGFloat(ms / maxVal) * 28))
                                        Text(String(format: "%.0f", ms))
                                            .font(.system(size: 8.5, design: .monospaced))
                                            .foregroundColor(.secondary)
                                    }
                                    .frame(maxWidth: .infinity)
                                }
                            }
                            .padding(.top, 2)
                        }

                        if let sum = model.pingSummary {
                            Text(sum)
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundColor(WirebeamPalette.emerald)
                        } else if let err = model.pingError {
                            Text(err)
                                .font(.system(size: 10))
                                .foregroundColor(.red)
                        }
                    }
                    .padding(10)
                    .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(Color.primary.opacity(0.045)))

                    // Live Port Check Card
                    VStack(alignment: .leading, spacing: 7) {
                        HStack {
                            Label("Port Check", systemImage: "network")
                                .font(.system(size: 11.5, weight: .semibold))
                            Spacer()
                            clientPickerMenu { host in
                                model.portCheckTarget = host
                                model.runPortCheck(host: host, ports: [22, 80, 443, 5432])
                            }
                        }

                        HStack(spacing: 6) {
                            TextField("Host or IP", text: $model.portCheckTarget)
                                .textFieldStyle(.roundedBorder)
                                .controlSize(.small)
                                .font(.system(size: 11, design: .monospaced))
                            TextField("Port", text: $model.customPortInput)
                                .textFieldStyle(.roundedBorder)
                                .controlSize(.small)
                                .frame(width: 56)
                                .font(.system(size: 11, design: .monospaced))
                                .onSubmit {
                                    if let p = Int(model.customPortInput.trimmingCharacters(in: .whitespaces)) {
                                        model.runPortCheck(host: model.portCheckTarget, ports: [p])
                                    }
                                }
                        }

                        HStack(spacing: 5) {
                            ForEach([22, 80, 443, 5432], id: \.self) { port in
                                Button("\(port)") {
                                    model.runPortCheck(host: model.portCheckTarget, ports: [port])
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.mini)
                                .disabled(model.portCheckRunning)
                            }
                            Button("All") {
                                model.runPortCheck(host: model.portCheckTarget, ports: [22, 80, 443, 5432])
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.mini)
                            .disabled(model.portCheckRunning)
                            if let p = Int(model.customPortInput.trimmingCharacters(in: .whitespaces)), p >= 1 && p <= 65535 {
                                Button("Go") {
                                    model.runPortCheck(host: model.portCheckTarget, ports: [p])
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.mini)
                                .disabled(model.portCheckRunning)
                            }
                        }

                        if model.portCheckRunning {
                            ProgressView().controlSize(.mini)
                        } else if !model.portCheckResults.isEmpty {
                            HStack(spacing: 5) {
                                ForEach(model.portCheckResults) { r in
                                    Text(r.open
                                        ? "\(r.port) Open\(r.latencyMs.map { String(format: " · %.0fms", $0) } ?? "")"
                                        : "\(r.port) Closed")
                                        .font(.system(size: 9.5, weight: .semibold, design: .monospaced))
                                        .foregroundColor(r.open ? WirebeamPalette.emerald : .secondary)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 3)
                                        .background(
                                            RoundedRectangle(cornerRadius: 5, style: .continuous)
                                                .fill(r.open ? WirebeamPalette.emerald.opacity(0.14) : Color.primary.opacity(0.06))
                                        )
                                }
                            }
                        }
                    }
                    .padding(10)
                    .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(Color.primary.opacity(0.045)))

                    // Traffic & Relay Sparkline Card
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Label("Traffic & Relay", systemImage: "chart.xyaxis.line")
                                .font(.system(size: 11.5, weight: .semibold))
                            Spacer()
                            Text("Relay \(WirebeamModel.formatBytes(model.totalRelayBytes))")
                                .font(.system(size: 9.5, design: .monospaced))
                                .foregroundColor(model.totalRelayBytes > 0 ? WirebeamPalette.amber : .secondary)
                        }

                        trafficSparkline(tx: model.txRateHistory, rx: model.rxRateHistory)
                            .frame(height: 30)

                        HStack {
                            Text("TX \(WirebeamModel.formatBytes(model.totalTxBytes))")
                                .foregroundColor(WirebeamPalette.emerald)
                            Spacer()
                            Text("RX \(WirebeamModel.formatBytes(model.totalRxBytes))")
                                .foregroundColor(Color(red: 0.220, green: 0.741, blue: 0.973))
                        }
                        .font(.system(size: 10, weight: .medium, design: .monospaced))
                    }
                    .padding(10)
                    .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(Color.primary.opacity(0.045)))

                    // Diagnostics Actions
                    HStack(spacing: 8) {
                        Button {
                            model.copyDiagnostics()
                        } label: {
                            Label("Copy Diagnostics", systemImage: "doc.on.doc")
                                .font(.system(size: 11, weight: .medium))
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)

                        Button {
                            model.saveDiagnosticsFile()
                        } label: {
                            Label("Save Report…", systemImage: "square.and.arrow.down")
                                .font(.system(size: 11, weight: .medium))
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }
                .padding(14)
            }

            Divider().opacity(0.6)
            bottomBar
        }
    }

    private func diagRow(_ label: String, _ value: String, ok: Bool? = nil) -> some View {
        HStack(alignment: .top, spacing: 6) {
            Text(label)
                .foregroundColor(.secondary)
                .frame(width: 58, alignment: .leading)
            Text(value)
                .foregroundColor(ok == true ? WirebeamPalette.emerald : ok == false ? .red : .primary)
                .font(.system(size: 10, design: .monospaced))
                .lineLimit(2)
                .textSelection(.enabled)
        }
    }

    private func trafficSparkline(tx: [Double], rx: [Double]) -> some View {
        GeometryReader { geo in
            let w = geo.size.width
            let h = geo.size.height
            let maxVal = max(1.0, (tx + rx).max() ?? 1.0)
            ZStack {
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .fill(Color.primary.opacity(0.04))
                sparkPath(values: rx, maxVal: maxVal, width: w, height: h)
                    .stroke(Color(red: 0.220, green: 0.741, blue: 0.973), lineWidth: 1.5)
                sparkPath(values: tx, maxVal: maxVal, width: w, height: h)
                    .stroke(WirebeamPalette.emerald, lineWidth: 1.5)
            }
        }
    }

    private func sparkPath(values: [Double], maxVal: Double, width: CGFloat, height: CGFloat) -> Path {
        var path = Path()
        guard values.count >= 2 else { return path }
        let stepX = width / CGFloat(values.count - 1)
        for (idx, val) in values.enumerated() {
            let x = CGFloat(idx) * stepX
            let y = height - 4 - CGFloat(min(1.0, val / maxVal)) * (height - 8)
            if idx == 0 { path.move(to: CGPoint(x: x, y: y)) }
            else { path.addLine(to: CGPoint(x: x, y: y)) }
        }
        return path
    }

    // MARK: - Share Port (HTTPS Tunnels) Pane

    private var tunnelsPane: some View {
        VStack(spacing: 0) {
            HStack(spacing: 8) {
                VStack(alignment: .leading, spacing: 1) {
                    Text("Share Port")
                        .font(.system(size: 15, weight: .semibold))
                    Text(activeNetwork.map { "HTTPS tunnels · \($0.name)" } ?? "HTTPS tunnels")
                        .font(.system(size: 10.5))
                        .foregroundColor(.secondary)
                }
                Spacer()
                if let net = activeNetwork {
                    Button {
                        Task { await model.loadTunnels(for: net) }
                    } label: {
                        Image(systemName: "arrow.clockwise")
                            .font(.system(size: 11))
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                    .disabled(model.isLoadingTunnels)
                }
                Button {
                    withAnimation(.easeInOut(duration: 0.14)) {
                        inspectorMode = .network
                    }
                } label: {
                    Text("Done")
                        .font(.system(size: 11, weight: .medium))
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 12)

            Divider().opacity(0.6)

            if let net = activeNetwork {
                ScrollView(.vertical, showsIndicators: true) {
                    VStack(alignment: .leading, spacing: 12) {
                        // Create Tunnel Card
                        VStack(alignment: .leading, spacing: 8) {
                            Text("EXPOSE LOCAL PORT")
                                .font(.system(size: 10, weight: .semibold))
                                .foregroundColor(.secondary)

                            HStack(alignment: .bottom, spacing: 12) {
                                VStack(alignment: .leading, spacing: 4) {
                                    Text("Local Port")
                                        .font(.system(size: 10, weight: .medium))
                                        .foregroundColor(.secondary)
                                    HStack(spacing: 4) {
                                        Text("localhost:")
                                            .font(.system(size: 11, design: .monospaced))
                                            .foregroundColor(.secondary)
                                        TextField("3000", text: $sharePortInput)
                                            .textFieldStyle(.roundedBorder)
                                            .controlSize(.small)
                                            .frame(width: 68)
                                            .font(.system(size: 11.5, design: .monospaced))
                                    }
                                }

                                Spacer()

                                VStack(alignment: .center, spacing: 4) {
                                    Text("Access")
                                        .font(.system(size: 10, weight: .medium))
                                        .foregroundColor(.secondary)
                                    Picker("Access", selection: $shareIsPublic) {
                                        Text("Private").tag(false)
                                        Text("Public").tag(true)
                                    }
                                    .pickerStyle(.segmented)
                                    .labelsHidden()
                                    .controlSize(.small)
                                    .frame(width: 124)
                                }
                            }

                            Button {
                                if let port = Int(sharePortInput.trimmingCharacters(in: .whitespaces)) {
                                    Task { await model.createTunnel(for: net, port: port, isPublic: shareIsPublic) }
                                } else {
                                    model.tunnelError = "Enter a valid port number (1–65535)."
                                }
                            } label: {
                                HStack {
                                    Spacer()
                                    if model.isCreatingTunnel {
                                        ProgressView().controlSize(.mini)
                                    } else {
                                        Label("Share & Copy URL", systemImage: "link.badge.plus")
                                            .font(.system(size: 11.5, weight: .semibold))
                                    }
                                    Spacer()
                                }
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                            .disabled(model.isCreatingTunnel)
                        }
                        .padding(11)
                        .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(Color.primary.opacity(0.045)))

                        if let err = model.tunnelError {
                            Text(err)
                                .font(.system(size: 10.5))
                                .foregroundColor(.red)
                                .padding(8)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(Color.red.opacity(0.12)))
                        }

                        // Active Tunnels List
                        let list = model.tunnelsByNetwork[net.id] ?? []
                        VStack(alignment: .leading, spacing: 6) {
                            Text("ACTIVE TUNNELS (\(list.count))")
                                .font(.system(size: 10, weight: .semibold))
                                .foregroundColor(.secondary)

                            if model.isLoadingTunnels && list.isEmpty {
                                HStack {
                                    Spacer()
                                    ProgressView().controlSize(.small)
                                    Spacer()
                                }
                                .padding(.vertical, 18)
                            } else if list.isEmpty {
                                Text("No active HTTPS tunnels in \(net.name).")
                                    .font(.system(size: 11.5))
                                    .foregroundColor(.secondary)
                                    .frame(maxWidth: .infinity, alignment: .center)
                                    .padding(.vertical, 18)
                                    .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(Color.primary.opacity(0.03)))
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                                            .strokeBorder(style: StrokeStyle(lineWidth: 1, dash: [4, 3]))
                                            .foregroundColor(Color.primary.opacity(0.14))
                                    )
                            } else {
                                ForEach(list) { tun in
                                    VStack(alignment: .leading, spacing: 5) {
                                        HStack(spacing: 6) {
                                            Text(tun.slug)
                                                .font(.system(size: 12, weight: .semibold))
                                                .lineLimit(1)
                                            Text(tun.accessMode.uppercased())
                                                .font(.system(size: 8.5, weight: .bold))
                                                .foregroundColor(tun.accessMode == "public" ? WirebeamPalette.amber : WirebeamPalette.emerald)
                                                .padding(.horizontal, 4)
                                                .padding(.vertical, 1)
                                                .background(
                                                    RoundedRectangle(cornerRadius: 4, style: .continuous)
                                                        .fill((tun.accessMode == "public" ? WirebeamPalette.amber : WirebeamPalette.emerald).opacity(0.16))
                                                )
                                            Spacer()
                                            Text(":\(tun.targetPort)")
                                                .font(.system(size: 10.5, design: .monospaced))
                                                .foregroundColor(.secondary)
                                        }

                                        HStack(spacing: 8) {
                                            if let url = tun.url {
                                                Button {
                                                    model.copyText(url, label: "tun_\(tun.id)", toast: "Copied tunnel URL")
                                                } label: {
                                                    Text(url)
                                                        .font(.system(size: 10, design: .monospaced))
                                                        .foregroundColor(.accentColor)
                                                        .lineLimit(1)
                                                        .truncationMode(.middle)
                                                }
                                                .buttonStyle(.borderless)
                                                Spacer()
                                                Button("Open") {
                                                    model.openInBrowser(url)
                                                }
                                                .buttonStyle(.bordered)
                                                .controlSize(.mini)
                                            } else {
                                                Spacer()
                                            }
                                            Button("Stop") {
                                                Task { await model.deleteTunnel(for: net, tunnelId: tun.id) }
                                            }
                                            .buttonStyle(.bordered)
                                            .controlSize(.mini)
                                            .foregroundColor(.red)
                                        }
                                    }
                                    .padding(9)
                                    .background(RoundedRectangle(cornerRadius: 9, style: .continuous).fill(Color.primary.opacity(0.045)))
                                }
                            }
                        }
                    }
                    .padding(14)
                }
            } else {
                Spacer()
                Text("Select a network first")
                    .foregroundColor(.secondary)
                Spacer()
            }

            Divider().opacity(0.6)
            bottomBar
        }
    }

    private var bottomBar: some View {
        HStack {
            versionBadge
            Spacer()
            Button("Quit") {
                onQuit()
            }
            .buttonStyle(.borderless)
            .font(.system(size: 11.5))
            .foregroundColor(.secondary)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 9)
    }

    @ViewBuilder
    private var exitNodeSection: some View {
        let exitNodes = model.peers.filter { $0.approved && ($0.is_exit_node ?? false) }
        if !exitNodes.isEmpty {
            HStack(spacing: 8) {
                HStack(spacing: 4) {
                    Image(systemName: "point.topright.arrow.triangle.backward.to.point.bottomleft.scurvepath")
                        .font(.system(size: 10, weight: .semibold))
                    Text("EXIT NODE")
                        .font(.system(size: 9.5, weight: .bold, design: .monospaced))
                }
                .foregroundColor(WirebeamPalette.amber)

                Spacer()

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
                .controlSize(.small)
                .labelsHidden()
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
            .background(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(WirebeamPalette.amber.opacity(0.12))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .strokeBorder(WirebeamPalette.amber.opacity(0.28), lineWidth: 1)
            )
        }
    }

    @ViewBuilder
    private var statusBanners: some View {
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
                        .font(.system(size: 11, weight: .semibold))
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(model.isUpdating)
            }
            .padding(10)
            .background(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(Color.accentColor.opacity(0.12))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .strokeBorder(Color.accentColor.opacity(0.35), lineWidth: 1)
            )
        } else if let status = model.updateStatus {
            Text(status)
                .font(.system(size: 11))
                .foregroundColor(.secondary)
        }

        if model.config != nil && !model.systemTunnelEnabled {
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

        if let err = model.errorMessage {
            Text(err)
                .font(.system(size: 11.5, weight: .medium))
                .foregroundColor(.primary)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(9)
                .background(
                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                        .fill(Color.red.opacity(0.18))
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                        .strokeBorder(Color.red.opacity(0.42), lineWidth: 1)
                )
        }
    }

    private var versionBadge: some View {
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
                    .foregroundColor(WirebeamPalette.emerald)
                    .help("Up to date")
            }
        }
    }

    // MARK: - Onboarding View (Signed Out)

    private var onboardingView: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                HStack(spacing: 9) {
                    RoundedRectangle(cornerRadius: 7, style: .continuous)
                        .fill(Color.primary)
                        .frame(width: 26, height: 26)
                        .overlay(
                            Text("W")
                                .font(.system(size: 14, weight: .bold))
                                .foregroundColor(Color(nsColor: .windowBackgroundColor))
                        )
                    VStack(alignment: .leading, spacing: 1) {
                        Text(model.appDisplayName)
                            .font(.system(size: 14.5, weight: .semibold))
                        Text("Not signed in")
                            .font(.system(size: 11))
                            .foregroundColor(.secondary)
                    }
                }
                Spacer()
                versionBadge
            }

            Divider()

            statusBanners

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

            Divider()

            HStack {
                Button("Console") {
                    model.openConsole()
                }
                .buttonStyle(.borderless)
                .font(.system(size: 12))

                Spacer()

                Button("Quit") {
                    onQuit()
                }
                .buttonStyle(.borderless)
                .font(.system(size: 12))
                .foregroundColor(.secondary)
            }
        }
        .padding(16)
        .frame(width: 330)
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
