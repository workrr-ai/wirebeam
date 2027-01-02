package io.wirebeam.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import org.json.JSONObject

private data class IPv4NetworkInfo(
    val ip: String,
    val network: String,
    val gateway: String,
    val prefixLen: Int,
)

/**
 * Android VpnService bridging the OS TUN fd to the Rust WireGuard tunnel engine in `libwirebeam_ffi.so`.
 * Supports split mesh routing (derived from configured CIDR) and full-tunnel exit-node routing (`0.0.0.0/0` + IPv6 block).
 * Excludes this app's own package via `addDisallowedApplication` so control-plane & UDP WireGuard
 * sockets never loop back into the TUN interface.
 */
class WirebeamVpnService : VpnService() {
    private var vpnInterface: ParcelFileDescriptor? = null
    private var tunnelHandle: Long = 0L
    private var currentConfigJson: String? = null
    private var currentExitNode: String? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                disconnect()
                return START_NOT_STICKY
            }
            ACTION_SET_EXIT_NODE -> {
                val prevUseExit = !currentExitNode.isNullOrBlank()
                val nextExit = intent.getStringExtra(EXTRA_EXIT_NODE)
                    ?.trim()
                    ?.takeIf { it.isNotEmpty() && it != "off" && it != "none" }
                val nextUseExit = !nextExit.isNullOrBlank()
                currentExitNode = nextExit
                val cfg = currentConfigJson ?: loadStoredConfig()
                if (cfg != null) {
                    currentConfigJson = cfg
                    if (tunnelHandle != 0L) {
                        WirebeamNative.setExitNode(tunnelHandle, nextExit)
                    }
                    // Only rebuild the OS TUN interface when toggling between split-mesh and full-tunnel modes.
                    if (vpnInterface == null || tunnelHandle == 0L || prevUseExit != nextUseExit) {
                        establishAndRun(cfg, nextExit)
                    }
                }
                return START_STICKY
            }
            else -> {
                val cfgJson = loadStoredConfig()
                val exitNode = intent?.getStringExtra(EXTRA_EXIT_NODE)
                    ?.trim()
                    ?.takeIf { it.isNotEmpty() && it != "off" && it != "none" }
                if (cfgJson.isNullOrBlank()) {
                    Log.w(TAG, "Missing encrypted device config in SecureConfigStore on VPN start")
                    stopSelf()
                    return START_NOT_STICKY
                }
                startForegroundNotification()
                currentConfigJson = cfgJson
                currentExitNode = exitNode
                establishAndRun(cfgJson, exitNode)
                return START_STICKY
            }
        }
    }

    private fun loadStoredConfig(): String? {
        val prefs = getSharedPreferences("wirebeam", Context.MODE_PRIVATE)
        return SecureConfigStore.load(prefs)
    }

    private fun establishAndRun(configJson: String, exitNode: String?) {
        val parsed = runCatching { JSONObject(configJson) }.getOrNull()
        val ipv4Cidr = parsed?.optString("ipv4_cidr", "10.13.0.2/16")
            ?.ifBlank { "10.13.0.2/16" } ?: "10.13.0.2/16"
        val cidrPrefix = parsed?.optString("cidr_prefix", "")?.takeIf { it.isNotBlank() }
        val net = parseIPv4Network(cidrPrefix, ipv4Cidr)
        val dnsSuffix = parsed?.optString("dns_suffix", "wirebeam.io")
            ?.ifBlank { "wirebeam.io" } ?: "wirebeam.io"

        val useExit = !exitNode.isNullOrBlank()
        val builder = Builder()
            .setSession("Wirebeam")
            .setMtu(1280)
            .addAddress(net.ip, net.prefixLen)
            .addSearchDomain(dnsSuffix)

        if (useExit) {
            builder.addRoute("0.0.0.0", 0)
            // Capture/block IPv6 inside the tunnel so dual-stack traffic cannot leak outside an IPv4-only exit node.
            builder.addAddress("fd00:7762::2", 128)
            builder.addRoute("::", 0)
            builder.addDnsServer(net.gateway)
            builder.addDnsServer("1.1.1.1")
        } else {
            builder.addRoute(net.network, net.prefixLen)
            builder.addDnsServer(net.gateway)
        }

        // Prevent Wirebeam's own control-plane & WireGuard UDP sockets from looping into TUN.
        runCatching { builder.addDisallowedApplication(packageName) }

        stopNativeTunnel()
        vpnInterface?.close()
        vpnInterface = null
        val pfd = builder.establish()
        if (pfd == null) {
            Log.e(TAG, "VpnService.Builder.establish() returned null")
            _connected.value = false
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }
        val handle = WirebeamNative.startTunnelFd(configJson, pfd.fd, exitNode)
        if (handle == 0L) {
            Log.e(TAG, "WirebeamNative.startTunnelFd() failed; closing TUN fd=${pfd.fd}")
            runCatching { pfd.close() }
            vpnInterface = null
            tunnelHandle = 0L
            activeHandle = 0L
            _connected.value = false
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }
        vpnInterface = pfd
        tunnelHandle = handle
        activeHandle = handle
        _connected.value = true
        Log.i(TAG, "Wirebeam VPN established (fd=${pfd.fd}, exit=${exitNode ?: "off"}, handle=$tunnelHandle)")
    }

    private fun startForegroundNotification() {
        val nm = getSystemService(NotificationManager::class.java)
        val channelId = "wirebeam_vpn"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            nm.createNotificationChannel(
                NotificationChannel(channelId, "Wirebeam VPN", NotificationManager.IMPORTANCE_LOW),
            )
        }
        val notif = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, channelId)
                .setContentTitle("Wirebeam connected")
                .setContentText("Private mesh tunnel is active")
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .build()
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
                .setContentTitle("Wirebeam connected")
                .setContentText("Private mesh tunnel is active")
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .build()
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
        } else {
            startForeground(NOTIF_ID, notif)
        }
    }

    private fun stopNativeTunnel() {
        if (tunnelHandle != 0L) {
            WirebeamNative.stopTunnel(tunnelHandle)
            tunnelHandle = 0L
            activeHandle = 0L
        }
    }

    private fun disconnect() {
        stopNativeTunnel()
        vpnInterface?.close()
        vpnInterface = null
        _connected.value = false
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        disconnect()
        super.onRevoke()
    }

    override fun onDestroy() {
        disconnect()
        super.onDestroy()
    }

    companion object {
        private const val TAG = "WirebeamVpnService"
        private const val NOTIF_ID = 1001
        const val ACTION_CONNECT = "io.wirebeam.app.CONNECT"
        const val ACTION_DISCONNECT = "io.wirebeam.app.DISCONNECT"
        const val ACTION_SET_EXIT_NODE = "io.wirebeam.app.SET_EXIT_NODE"
        const val EXTRA_EXIT_NODE = "exit_node"

        @Volatile
        private var activeHandle: Long = 0L

        private val _connected = MutableStateFlow(false)
        val connected: StateFlow<Boolean> = _connected

        fun currentStatusJson(): String {
            val h = activeHandle
            return if (h != 0L) WirebeamNative.getStatusJson(h) else "{}"
        }

        private fun parseIPv4UInt(ip: String): Long? {
            val parts = ip.split(".")
            if (parts.size != 4) return null
            var out = 0L
            for (part in parts) {
                val octet = part.toLongOrNull() ?: return null
                if (octet !in 0L..255L) return null
                out = (out shl 8) or octet
            }
            return out
        }

        private fun formatIPv4(value: Long): String =
            "${(value shr 24) and 0xffL}.${(value shr 16) and 0xffL}.${(value shr 8) and 0xffL}.${value and 0xffL}"

        private fun parseIPv4Network(cidrPrefix: String?, ipv4Cidr: String): IPv4NetworkInfo {
            val ipParts = ipv4Cidr.split("/", limit = 2)
            val ipStr = ipParts.getOrNull(0)?.trim()?.ifBlank { "10.13.0.2" } ?: "10.13.0.2"
            val assignedIp = parseIPv4UInt(ipStr) ?: 0x0a0d0002L
            val assignedPrefix = ipParts.getOrNull(1)?.trim()?.toIntOrNull()

            var netBase = assignedIp
            var prefixLen = 16
            if (!cidrPrefix.isNullOrBlank()) {
                val pParts = cidrPrefix.trim().split("/", limit = 2)
                val parsedBase = pParts.getOrNull(0)?.let { parseIPv4UInt(it) }
                val parsedLen = pParts.getOrNull(1)?.toIntOrNull()
                if (parsedBase != null && parsedLen != null && parsedLen in 1..30) {
                    netBase = parsedBase
                    prefixLen = parsedLen
                }
            } else if (assignedPrefix != null && assignedPrefix in 1..30) {
                prefixLen = assignedPrefix
            }

            val mask = if (prefixLen == 0) 0L else (0xffffffffL shl (32 - prefixLen)) and 0xffffffffL
            val network = netBase and mask
            val gateway = if (prefixLen < 31) (network + 1L) and 0xffffffffL else network
            return IPv4NetworkInfo(
                ip = formatIPv4(assignedIp),
                network = formatIPv4(network),
                gateway = formatIPv4(gateway),
                prefixLen = prefixLen,
            )
        }
    }
}
