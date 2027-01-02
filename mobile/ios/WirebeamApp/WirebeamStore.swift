import Foundation
import NetworkExtension
import Security
import UIKit
import WirebeamFFI

struct MobileConfig: Codable {
    var control_url: String
    var network_id: String
    var node_id: String
    var node_name: String
    var dns_suffix: String
    var ipv4_cidr: String
    var cidr_prefix: String? = nil
    var device_token: String
    var public_key: String
    var private_key_path: String
    var private_key_base64: String?

    var ipv4: String {
        ipv4_cidr.split(separator: "/").first.map(String.init) ?? ipv4_cidr
    }
}

struct PeerStatsModel: Codable {
    let path: String
    let tx_bytes: UInt64
    let rx_bytes: UInt64
}

struct PeerModel: Codable, Identifiable {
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

struct MeshStateModel: Codable {
    let self_ipv4: String
    let dns_suffix: String
    let approved: Bool
    let active_exit_node: String?
    let peers: [PeerModel]
    let stats: [String: PeerStatsModel]?
}

private struct EnrollEnvelope: Codable {
    let ok: Bool
    let config: MobileConfig?
    let error: String?
}

@MainActor
final class WirebeamStore: ObservableObject {
    @Published var config: MobileConfig?
    @Published var isConnected = false
    @Published var isBusy = false
    @Published var errorMessage: String?
    @Published var peers: [PeerModel] = []
    @Published var peerStats: [String: PeerStatsModel] = [:]
    @Published var activeExitNodeId: String?

    private let appGroup = "group.io.wirebeam.app"
    private let configKey = "wirebeam.mobile.config"
    private var manager: NETunnelProviderManager?
    private var pollTimer: Timer?

    init() {
        config = loadConfigFromKeychain()
        Task { await refreshManager() }
        startPolling()
    }

    deinit {
        pollTimer?.invalidate()
    }

    var availableExitNodes: [PeerModel] {
        peers.filter { $0.approved && ($0.is_exit_node ?? false) }
    }

    func enroll(joinToken: String, deviceName: String) async -> Bool {
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        let trimmedToken = joinToken.trimmingCharacters(in: .whitespacesAndNewlines)
        let fallbackName = deviceName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? UIDevice.current.name
            : deviceName.trimmingCharacters(in: .whitespacesAndNewlines)

        let rawJson = await Task.detached(priority: .userInitiated) { () -> String in
            let ptr = trimmedToken.withCString { tokPtr in
                fallbackName.withCString { namePtr in
                    "ios".withCString { osPtr in
                        wirebeam_enroll_join_token(tokPtr, namePtr, osPtr)
                    }
                }
            }
            guard let ptr = ptr else { return "{\"ok\":false,\"error\":\"FFI returned null\"}" }
            defer { wirebeam_free_string(ptr) }
            return String(cString: ptr)
        }.value

        guard let data = rawJson.data(using: .utf8),
              let env = try? JSONDecoder().decode(EnrollEnvelope.self, from: data) else {
            errorMessage = "Invalid response from enrollment engine."
            return false
        }
        guard env.ok, let cfg = env.config else {
            errorMessage = env.error ?? "Enrollment failed."
            return false
        }

        do {
            try saveConfigToKeychain(cfg)
        } catch {
            errorMessage = error.localizedDescription
            return false
        }
        config = cfg
        await refreshManager()
        return true
    }

    func signOut() async {
        await disconnect()
        do {
            try deleteConfigFromKeychain()
        } catch {
            errorMessage = error.localizedDescription
        }
        if let mgr = manager {
            mgr.protocolConfiguration = nil
            try? await mgr.removeFromPreferences()
            manager = nil
        } else if let list = try? await NETunnelProviderManager.loadAllFromPreferences() {
            for mgr in list where (mgr.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == "io.wirebeam.app.tunnel" {
                mgr.protocolConfiguration = nil
                try? await mgr.removeFromPreferences()
            }
        }
        config = nil
        peers = []
        peerStats = [:]
        activeExitNodeId = nil
    }

    func toggleConnection() async {
        if isConnected {
            await disconnect()
        } else {
            await connect()
        }
    }

    func connect() async {
        guard let cfg = config else { return }
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            let mgr = try await ensureManager(for: cfg)
            var options: [String: NSObject] = [
                "ipv4": cfg.ipv4 as NSString,
                "ipv4_cidr": cfg.ipv4_cidr as NSString,
                "dns_suffix": cfg.dns_suffix as NSString,
            ]
            if let prefix = cfg.cidr_prefix, !prefix.isEmpty {
                options["cidr_prefix"] = prefix as NSString
            }
            if let exitId = activeExitNodeId {
                options["exit_node"] = exitId as NSString
            }
            try mgr.connection.startVPNTunnel(options: options)
            isConnected = true
        } catch {
            errorMessage = error.localizedDescription
            isConnected = false
        }
    }

    func disconnect() async {
        manager?.connection.stopVPNTunnel()
        isConnected = false
    }

    func selectExitNode(_ peerIdOrNil: String?) async {
        activeExitNodeId = peerIdOrNil
        guard let session = manager?.connection as? NETunnelProviderSession, isConnected else {
            return
        }
        var payload: [String: Any] = ["cmd": "exit_node"]
        if let id = peerIdOrNil {
            payload["name"] = id
        }
        guard let data = try? JSONSerialization.data(withJSONObject: payload) else { return }
        try? session.sendProviderMessage(data) { [weak self] _ in
            Task { @MainActor in
                await self?.pollTunnelStatus()
            }
        }
    }

    private func refreshManager() async {
        do {
            let list = try await NETunnelProviderManager.loadAllFromPreferences()
            manager = list.first
            if let st = manager?.connection.status {
                isConnected = (st == .connected || st == .connecting || st == .reasserting)
            }
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func ensureManager(for cfg: MobileConfig) async throws -> NETunnelProviderManager {
        if let existing = manager {
            try await configure(existing, with: cfg)
            return existing
        }
        let mgr = NETunnelProviderManager()
        try await configure(mgr, with: cfg)
        manager = mgr
        return mgr
    }

    private func configure(_ mgr: NETunnelProviderManager, with cfg: MobileConfig) async throws {
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = "io.wirebeam.app.tunnel"
        proto.serverAddress = cfg.control_url
        // Store only non-secret routing metadata in providerConfiguration;
        // private_key_base64 and device_token live exclusively in the shared Keychain.
        var metadata: [String: Any] = [
            "ipv4": cfg.ipv4,
            "ipv4_cidr": cfg.ipv4_cidr,
            "dns_suffix": cfg.dns_suffix,
            "node_id": cfg.node_id,
            "network_id": cfg.network_id,
        ]
        if let prefix = cfg.cidr_prefix, !prefix.isEmpty {
            metadata["cidr_prefix"] = prefix
        }
        proto.providerConfiguration = metadata
        mgr.protocolConfiguration = proto
        mgr.localizedDescription = "Wirebeam"
        mgr.isEnabled = true
        try await mgr.saveToPreferences()
        try await mgr.loadFromPreferences()
    }

    private func startPolling() {
        pollTimer = Timer.scheduledTimer(withTimeInterval: 2.5, repeats: true) { [weak self] _ in
            Task { @MainActor in
                await self?.pollTunnelStatus()
            }
        }
    }

    private func pollTunnelStatus() async {
        guard let mgr = manager else { return }
        let status = mgr.connection.status
        isConnected = (status == .connected || status == .connecting || status == .reasserting)
        guard status == .connected, let session = mgr.connection as? NETunnelProviderSession else {
            return
        }
        let req = "{\"cmd\":\"status\"}".data(using: .utf8)!
        try? session.sendProviderMessage(req) { [weak self] respData in
            guard let respData = respData,
                  let mesh = try? JSONDecoder().decode(MeshStateModel.self, from: respData) else { return }
            Task { @MainActor in
                self?.peers = mesh.peers
                self?.peerStats = mesh.stats ?? [:]
                self?.activeExitNodeId = mesh.active_exit_node
            }
        }
    }

    // MARK: - Keychain Persistence

    private func resolvedKeychainAccessGroup() -> String {
        if let value = Bundle.main.object(forInfoDictionaryKey: "WirebeamKeychainAccessGroup") as? String {
            let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty && !trimmed.contains("$(") && !trimmed.hasPrefix(".") {
                return trimmed
            }
        }
        return appGroup
    }

    private func keychainError(_ status: OSStatus, action: String) -> NSError {
        let detail = (SecCopyErrorMessageString(status, nil) as String?) ?? "OSStatus \(status)"
        return NSError(
            domain: NSOSStatusErrorDomain,
            code: Int(status),
            userInfo: [NSLocalizedDescriptionKey: "Keychain \(action) failed: \(detail)"]
        )
    }

    private func saveConfigToKeychain(_ cfg: MobileConfig) throws {
        let data = try JSONEncoder().encode(cfg)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: configKey,
            kSecAttrAccessGroup as String: resolvedKeychainAccessGroup(),
        ]
        let delStatus = SecItemDelete(query as CFDictionary)
        guard delStatus == errSecSuccess || delStatus == errSecItemNotFound else {
            throw keychainError(delStatus, action: "delete")
        }
        var attrs = query
        attrs[kSecValueData as String] = data
        attrs[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let addStatus = SecItemAdd(attrs as CFDictionary, nil)
        guard addStatus == errSecSuccess else {
            throw keychainError(addStatus, action: "save")
        }
    }

    private func loadConfigFromKeychain() -> MobileConfig? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: configKey,
            kSecAttrAccessGroup as String: resolvedKeychainAccessGroup(),
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var out: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &out)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else {
            errorMessage = keychainError(status, action: "read").localizedDescription
            return nil
        }
        guard let data = out as? Data else { return nil }
        return try? JSONDecoder().decode(MobileConfig.self, from: data)
    }

    private func deleteConfigFromKeychain() throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: configKey,
            kSecAttrAccessGroup as String: resolvedKeychainAccessGroup(),
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw keychainError(status, action: "delete")
        }
    }
}
