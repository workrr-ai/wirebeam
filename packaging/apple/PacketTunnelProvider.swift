import Foundation
import NetworkExtension
import WirebeamFFI

private func wirebeamPacketCallback(ctx: UnsafeMutableRawPointer?, data: UnsafePointer<UInt8>?, len: Int) {
    guard let ctx = ctx, let data = data, len > 0 else { return }
    let provider = Unmanaged<PacketTunnelProvider>.fromOpaque(ctx).takeUnretainedValue()
    let packet = Data(bytes: data, count: len)
    provider.deliverInboundPacket(packet)
}

/// Apple NetworkExtension packet tunnel backed by `libwirebeam_ffi.a` (`WirebeamFFI.xcframework`).
/// Supports both split mesh routing (`10.13.0.0/16`) and full-tunnel exit-node routing (`0.0.0.0/0`).
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private var tunnelHandle: OpaquePointer?
    private var isRunning = false
    private var assignedIP = "10.13.0.2"
    private var dnsSuffix = "wirebeam.io"
    private var activeExitNode: String?

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        let protoCfg = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        let configJson = (options?["config_json"] as? String) ?? (protoCfg?["config_json"] as? String) ?? ""
        assignedIP = (options?["ipv4"] as? String) ?? (protoCfg?["ipv4"] as? String) ?? "10.13.0.2"
        dnsSuffix = (options?["dns_suffix"] as? String) ?? (protoCfg?["dns_suffix"] as? String) ?? "wirebeam.io"
        activeExitNode = (options?["exit_node"] as? String) ?? (protoCfg?["exit_node"] as? String)

        guard !configJson.isEmpty else {
            let err = NSError(domain: "io.wirebeam.tunnel", code: 1, userInfo: [NSLocalizedDescriptionKey: "Missing device config_json"])
            completionHandler(err)
            return
        }

        let settings = buildNetworkSettings(useExitNode: activeExitNode != nil && !(activeExitNode?.isEmpty ?? true))
        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self = self else { return }
            if let error = error {
                completionHandler(error)
                return
            }

            let ctx = Unmanaged.passUnretained(self).toOpaque()
            let handle: OpaquePointer? = configJson.withCString { cfgPtr in
                if let exit = self.activeExitNode, !exit.isEmpty {
                    return exit.withCString { exitPtr in
                        wirebeam_tunnel_start_callbacks(cfgPtr, exitPtr, wirebeamPacketCallback, ctx)
                    }
                } else {
                    return wirebeam_tunnel_start_callbacks(cfgPtr, nil, wirebeamPacketCallback, ctx)
                }
            }

            guard let handle = handle else {
                let err = NSError(domain: "io.wirebeam.tunnel", code: 2, userInfo: [NSLocalizedDescriptionKey: "Failed to start Wirebeam Rust tunnel"])
                completionHandler(err)
                return
            }

            self.tunnelHandle = handle
            self.isRunning = true
            self.beginPacketReadLoop()
            completionHandler(nil)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        isRunning = false
        if let handle = tunnelHandle {
            wirebeam_tunnel_stop(handle)
            tunnelHandle = nil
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

        switch cmd {
        case "status":
            guard let handle = tunnelHandle, let ptr = wirebeam_tunnel_status_json(handle) else {
                completionHandler?(nil)
                return
            }
            defer { wirebeam_free_string(ptr) }
            completionHandler?(String(cString: ptr).data(using: .utf8))

        case "exit_node":
            let nextExit = (obj["name"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
            let normalized = (nextExit?.isEmpty == false && nextExit != "off" && nextExit != "none") ? nextExit : nil
            let ok: Bool
            if let handle = tunnelHandle {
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
        guard isRunning else { return }
        packetFlow.writePackets([packet], withProtocols: [NSNumber(value: AF_INET)])
    }

    private func buildNetworkSettings(useExitNode: Bool) -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "10.13.0.1")
        let ipv4 = NEIPv4Settings(addresses: [assignedIP], subnetMasks: ["255.255.0.0"])
        if useExitNode {
            ipv4.includedRoutes = [NEIPv4Route.default()]
        } else {
            ipv4.includedRoutes = [
                NEIPv4Route(destinationAddress: "10.13.0.0", subnetMask: "255.255.0.0")
            ]
        }
        settings.ipv4Settings = ipv4

        let dns = NEDNSSettings(servers: useExitNode ? ["1.1.1.1", "10.13.0.1"] : ["10.13.0.1"])
        dns.matchDomains = useExitNode ? [""] : [dnsSuffix]
        settings.dnsSettings = dns
        settings.mtu = 1280
        return settings
    }

    private func beginPacketReadLoop() {
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self = self, self.isRunning, let handle = self.tunnelHandle else { return }
            for packet in packets {
                packet.withUnsafeBytes { raw in
                    guard let ptr = raw.bindMemory(to: UInt8.self).baseAddress else { return }
                    _ = wirebeam_tunnel_push_packet(handle, ptr, raw.count)
                }
            }
            self.beginPacketReadLoop()
        }
    }
}
