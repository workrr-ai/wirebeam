package io.wirebeam.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import org.json.JSONObject

/**
 * Android VpnService bridging the OS TUN fd to the Rust WireGuard tunnel engine in `libwirebeam_ffi.so`.
 * Supports split mesh routing (`10.13.0.0/16`) and full-tunnel exit-node routing (`0.0.0.0/0`).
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
                val nextExit = intent.getStringExtra(EXTRA_EXIT_NODE)
                    ?.trim()
                    ?.takeIf { it.isNotEmpty() && it != "off" && it != "none" }
                currentExitNode = nextExit
                val cfg = currentConfigJson
                if (cfg != null) {
                    if (tunnelHandle != 0L) {
                        WirebeamNative.setExitNode(tunnelHandle, nextExit)
                    }
                    establishAndRun(cfg, nextExit)
                }
                return START_STICKY
            }
            else -> {
                val cfgJson = intent?.getStringExtra(EXTRA_CONFIG_JSON)
                val exitNode = intent?.getStringExtra(EXTRA_EXIT_NODE)
                    ?.trim()
                    ?.takeIf { it.isNotEmpty() && it != "off" && it != "none" }
                if (cfgJson.isNullOrBlank()) {
                    Log.w(TAG, "Missing EXTRA_CONFIG_JSON on VPN start")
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

    private fun establishAndRun(configJson: String, exitNode: String?) {
        val parsed = runCatching { JSONObject(configJson) }.getOrNull()
        val assignedIp = parsed?.optString("ipv4_cidr", "10.13.0.2/32")
            ?.substringBefore("/")
            ?.ifBlank { "10.13.0.2" } ?: "10.13.0.2"
        val dnsSuffix = parsed?.optString("dns_suffix", "wirebeam.io")
            ?.ifBlank { "wirebeam.io" } ?: "wirebeam.io"

        val useExit = !exitNode.isNullOrBlank()
        val builder = Builder()
            .setSession("Wirebeam")
            .setMtu(1280)
            .addAddress(assignedIp, 16)
            .addSearchDomain(dnsSuffix)

        if (useExit) {
            builder.addRoute("0.0.0.0", 0)
            builder.addDnsServer("1.1.1.1")
            builder.addDnsServer("10.13.0.1")
        } else {
            builder.addRoute("10.13.0.0", 16)
            builder.addDnsServer("10.13.0.1")
        }

        // Prevent Wirebeam's own control-plane & WireGuard UDP sockets from looping into TUN.
        runCatching { builder.addDisallowedApplication(packageName) }

        stopNativeTunnel()
        vpnInterface?.close()
        val pfd = builder.establish()
        if (pfd == null) {
            Log.e(TAG, "VpnService.Builder.establish() returned null")
            _connected.value = false
            return
        }
        vpnInterface = pfd
        tunnelHandle = WirebeamNative.startTunnelFd(configJson, pfd.fd, exitNode)
        activeHandle = tunnelHandle
        _connected.value = tunnelHandle != 0L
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
        const val EXTRA_CONFIG_JSON = "config_json"
        const val EXTRA_EXIT_NODE = "exit_node"

        @Volatile
        private var activeHandle: Long = 0L

        private val _connected = MutableStateFlow(false)
        val connected: StateFlow<Boolean> = _connected

        fun currentStatusJson(): String {
            val h = activeHandle
            return if (h != 0L) WirebeamNative.getStatusJson(h) else "{}"
        }
    }
}
