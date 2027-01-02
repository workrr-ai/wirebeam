import Foundation
import NetworkExtension
import Security
import WirebeamFFI

private func wirebeamPacketCallback(ctx: UnsafeMutableRawPointer?, data: UnsafePointer<UInt8>?, len: Int) {
    guard let ctx = ctx, let data = data, len > 0 else { return }
    let provider = Unmanaged<PacketTunnelProvider>.fromOpaque(ctx).takeUnretainedValue()
    let packet = Data(bytes: data, count: len)
    provider.deliverInboundPacket(packet)
}

private struct IPv4NetworkInfo {
    let ip: String
    let network: String
    let mask: String
    let gateway: String
    let prefixLen: Int
}

/// Apple NetworkExtension packet tunnel backed by `libwirebeam_ffi.a` (`WirebeamFFI.xcframework`).
/// Supports both split mesh routing (derived from configured CIDR) and full-tunnel exit-node routing (`0.0.0.0/0` + IPv6 block).
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let appGroup = "group.io.wirebeam.app"
    private let configKey = "wirebeam.mobile.config"
    private let stateLock = NSLock()
    private var tunnelHandle: OpaquePointer?
    private var callbackCtx: UnsafeMutableRawPointer?
    private var isRunning = false
    private var stopping = false
    private var assignedCidr = "10.13.0.2/16"
    private var configuredCidrPrefix: String?
    private var dnsSuffix = "wirebeam.io"
    private var activeExitNode: String?

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        stateLock.lock()
        stopping = false
        isRunning = false
        stateLock.unlock()

        // Secrets (private_key_base64, device_token) are loaded exclusively from the shared Keychain.
        let kcResult = loadConfigJsonFromKeychain()
        guard kcResult.status == errSecSuccess, let configJson = kcResult.json, !configJson.isEmpty else {
            let detail = (SecCopyErrorMessageString(kcResult.status, nil) as String?) ?? "OSStatus \(kcResult.status)"
            let msg = kcResult.status == errSecItemNotFound
                ? "Missing device configuration in shared Keychain."
                : "Failed to read device configuration from Keychain: \(detail)"
            let err = NSError(domain: "io.wirebeam.tunnel", code: 1, userInfo: [NSLocalizedDescriptionKey: msg])
            completionHandler(err)
            return
        }

        let protoCfg = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        let parsedCfg = configJson.data(using: .utf8)
            .flatMap { (try? JSONSerialization.jsonObject(with: $0)) as? [String: Any] }

        let cfgCidr = (parsedCfg?["ipv4_cidr"] as? String)
            ?? (options?["ipv4_cidr"] as? String)
            ?? (protoCfg?["ipv4_cidr"] as? String)
            ?? (options?["ipv4"] as? String)
            ?? (protoCfg?["ipv4"] as? String)
            ?? "10.13.0.2/16"
        assignedCidr = cfgCidr
        configuredCidrPrefix = (parsedCfg?["cidr_prefix"] as? String)
            ?? (options?["cidr_prefix"] as? String)
            ?? (protoCfg?["cidr_prefix"] as? String)
        dnsSuffix = (parsedCfg?["dns_suffix"] as? String)
            ?? (options?["dns_suffix"] as? String)
            ?? (protoCfg?["dns_suffix"] as? String)
            ?? "wirebeam.io"
        activeExitNode = (options?["exit_node"] as? String) ?? (protoCfg?["exit_node"] as? String)

        let settings = buildNetworkSettings(useExitNode: activeExitNode != nil && !(activeExitNode?.isEmpty ?? true))
        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self = self else { return }
            if let error = error {
                completionHandler(error)
                return
            }

            self.stateLock.lock()
            let canceledBeforeStart = self.stopping
            self.stateLock.unlock()
            if canceledBeforeStart {
                let err = NSError(domain: "io.wirebeam.tunnel", code: 3, userInfo: [NSLocalizedDescriptionKey: "Tunnel start canceled"])
                completionHandler(err)
                return
            }

            // Retain self across the lifetime of native callbacks; balanced only after
            // `wirebeam_tunnel_stop` returns (which blocks until active callbacks exit).
            let ctx = Unmanaged.passRetained(self).toOpaque()
            let exitNode = self.activeExitNode
            let handle: OpaquePointer? = configJson.withCString { cfgPtr in
                if let exit = exitNode, !exit.isEmpty {
                    return exit.withCString { exitPtr in
                        wirebeam_tunnel_start_callbacks(cfgPtr, exitPtr, wirebeamPacketCallback, ctx)
                    }
                } else {
                    return wirebeam_tunnel_start_callbacks(cfgPtr, nil, wirebeamPacketCallback, ctx)
                }
            }

            guard let handle = handle else {
                Unmanaged<PacketTunnelProvider>.fromOpaque(ctx).release()
                let err = NSError(domain: "io.wirebeam.tunnel", code: 2, userInfo: [NSLocalizedDescriptionKey: "Failed to start Wirebeam Rust tunnel"])
                completionHandler(err)
                return
            }

            self.stateLock.lock()
            if self.stopping {
                self.stateLock.unlock()
                wirebeam_tunnel_stop(handle)
                Unmanaged<PacketTunnelProvider>.fromOpaque(ctx).release()
                let err = NSError(domain: "io.wirebeam.tunnel", code: 3, userInfo: [NSLocalizedDescriptionKey: "Tunnel start canceled"])
                completionHandler(err)
                return
            }
            self.tunnelHandle = handle
            self.callbackCtx = ctx
            self.isRunning = true
            self.stateLock.unlock()

            self.beginPacketReadLoop()
            completionHandler(nil)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        stateLock.lock()
        stopping = true
        isRunning = false
        let handle = tunnelHandle
        tunnelHandle = nil
        let ctx = callbackCtx
        callbackCtx = nil
        stateLock.unlock()

        if let handle = handle {
            wirebeam_tunnel_stop(handle)
        }
        if let ctx = ctx {
            Unmanaged<PacketTunnelProvider>.fromOpaque(ctx).release()
        }
        NSLog("Wirebeam PacketTunnel stopped (reason=%ld)", reason.rawValue)
        completionHandler()
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        guard let obj = (try? JSONSerialization.jsonObject(with: messageData)) as? [String: Any],
              let cmd = obj["cmd"] as? String else {
            completionHandler?(nil)
            return
        }

        stateLock.lock()
        let handle = tunnelHandle
        stateLock.unlock()

        switch cmd {
        case "status":
            guard let handle = handle, let ptr = wirebeam_tunnel_status_json(handle) else {
                completionHandler?(nil)
                return
            }
            defer { wirebeam_free_string(ptr) }
            completionHandler?(String(cString: ptr).data(using: .utf8))

        case "exit_node":
            let nextExit = (obj["name"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
            let normalized = (nextExit?.isEmpty == false && nextExit != "off" && nextExit != "none") ? nextExit : nil
            let ok: Bool
            if let handle = handle {
                if let ex = normalized {
                    ok = ex.withCString { wirebeam_tunnel_set_exit_node(handle, $0) }
                } else {
                    ok = wirebeam_tunnel_set_exit_node(handle, nil)
                }
            } else {
                ok = false
            }
            if ok {
                activeExitNode = normalized
                let settings = buildNetworkSettings(useExitNode: normalized != nil)
                setTunnelNetworkSettings(settings) { _ in
                    let resp = "{\"ok\":true}".data(using: .utf8)
                    completionHandler?(resp)
                }
            } else {
                completionHandler?("{\"ok\":false}".data(using: .utf8))
            }

        default:
            completionHandler?(nil)
        }
    }

    fileprivate func deliverInboundPacket(_ packet: Data) {
        stateLock.lock()
        let running = isRunning
        stateLock.unlock()
        guard running, let first = packet.first else { return }
        let proto: Int32 = (first >> 4) == 6 ? AF_INET6 : AF_INET
        packetFlow.writePackets([packet], withProtocols: [NSNumber(value: proto)])
    }

    private func buildNetworkSettings(useExitNode: Bool) -> NEPacketTunnelNetworkSettings {
        let net = Self.parseIPv4Network(cidrPrefix: configuredCidrPrefix, ipv4Cidr: assignedCidr)
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: net.gateway)
        let ipv4 = NEIPv4Settings(addresses: [net.ip], subnetMasks: [net.mask])
        if useExitNode {
            ipv4.includedRoutes = [NEIPv4Route.default()]
            // Capture and sinkhole IPv6 inside the tunnel so dual-stack traffic cannot
            // leak outside an IPv4-only exit node.
            let ipv6 = NEIPv6Settings(addresses: ["fd00:7762::2"], networkPrefixLengths: [128])
            ipv6.includedRoutes = [NEIPv6Route.default()]
            settings.ipv6Settings = ipv6
        } else {
            ipv4.includedRoutes = [
                NEIPv4Route(destinationAddress: net.network, subnetMask: net.mask)
            ]
        }
        settings.ipv4Settings = ipv4

        let dns = NEDNSSettings(servers: useExitNode ? [net.gateway, "1.1.1.1"] : [net.gateway])
        dns.matchDomains = useExitNode ? [""] : [dnsSuffix]
        settings.dnsSettings = dns
        settings.mtu = 1280
        return settings
    }

    private func beginPacketReadLoop() {
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self = self else { return }
            self.stateLock.lock()
            let running = self.isRunning
            let handle = self.tunnelHandle
            self.stateLock.unlock()
            guard running, let handle = handle else { return }
            for packet in packets {
                // Drop captured IPv6 packets cleanly when sinkholing IPv6 for IPv4-only exit nodes.
                if let first = packet.first, (first >> 4) == 6 {
                    continue
                }
                packet.withUnsafeBytes { raw in
                    guard let ptr = raw.bindMemory(to: UInt8.self).baseAddress else { return }
                    _ = wirebeam_tunnel_push_packet(handle, ptr, raw.count)
                }
            }
            self.beginPacketReadLoop()
        }
    }

    private func resolvedKeychainAccessGroup() -> String {
        if let value = Bundle.main.object(forInfoDictionaryKey: "WirebeamKeychainAccessGroup") as? String {
            let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty && !trimmed.contains("$(") && !trimmed.hasPrefix(".") {
                return trimmed
            }
        }
        return appGroup
    }

    private func loadConfigJsonFromKeychain() -> (json: String?, status: OSStatus) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: configKey,
            kSecAttrAccessGroup as String: resolvedKeychainAccessGroup(),
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var out: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &out)
        guard status == errSecSuccess,
              let data = out as? Data,
              let str = String(data: data, encoding: .utf8) else {
            return (nil, status)
        }
        return (str, status)
    }

    private static func parseIPv4UInt32(_ ip: String) -> UInt32? {
        let parts = ip.split(separator: ".")
        guard parts.count == 4 else { return nil }
        var out: UInt32 = 0
        for part in parts {
            guard let octet = UInt32(part), octet <= 255 else { return nil }
            out = (out << 8) | octet
        }
        return out
    }

    private static func formatIPv4(_ value: UInt32) -> String {
        "\((value >> 24) & 0xff).\((value >> 16) & 0xff).\((value >> 8) & 0xff).\(value & 0xff)"
    }

    private static func parseIPv4Network(cidrPrefix: String?, ipv4Cidr: String) -> IPv4NetworkInfo {
        let ipParts = ipv4Cidr.split(separator: "/", maxSplits: 1)
        let ipStr = ipParts.first.map(String.init)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "10.13.0.2"
        let assignedIpVal = parseIPv4UInt32(ipStr) ?? 0x0a0d_0002
        let assignedPrefix = ipParts.count == 2 ? Int(ipParts[1].trimmingCharacters(in: .whitespacesAndNewlines)) : nil

        var netBaseVal = assignedIpVal
        var prefixLen: Int = 16
        if let rawPrefix = cidrPrefix?.trimmingCharacters(in: .whitespacesAndNewlines), !rawPrefix.isEmpty {
            let pParts = rawPrefix.split(separator: "/", maxSplits: 1)
            if pParts.count == 2,
               let parsedBase = parseIPv4UInt32(String(pParts[0])),
               let parsedLen = Int(pParts[1]),
               parsedLen >= 1 && parsedLen <= 30 {
                netBaseVal = parsedBase
                prefixLen = parsedLen
            }
        } else if let len = assignedPrefix, len >= 1 && len <= 30 {
            prefixLen = len
        }

        let maskVal: UInt32 = prefixLen == 0 ? 0 : (~UInt32(0) << (32 - prefixLen))
        let networkVal = netBaseVal & maskVal
        let gatewayVal = prefixLen < 31 ? (networkVal &+ 1) : networkVal
        return IPv4NetworkInfo(
            ip: formatIPv4(assignedIpVal),
            network: formatIPv4(networkVal),
            mask: formatIPv4(maskVal),
            gateway: formatIPv4(gatewayVal),
            prefixLen: prefixLen
        )
    }
}
