package io.wirebeam.app

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

data class PeerRow(
    val id: String,
    val name: String,
    val ipv4: String,
    val online: Boolean,
    val isExitNode: Boolean,
    val path: String,
)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme {
                Surface(modifier = Modifier.fillMaxSize()) {
                    WirebeamScreen()
                }
            }
        }
    }
}

@Composable
private fun WirebeamScreen() {
    val context = LocalContext.current
    val prefs = remember { context.getSharedPreferences("wirebeam", Context.MODE_PRIVATE) }
    val scope = rememberCoroutineScope()

    var configJson by remember { mutableStateOf(SecureConfigStore.load(prefs)) }
    var activeExitNode by remember { mutableStateOf(prefs.getString("active_exit_node", null)) }
    var peers by remember { mutableStateOf<List<PeerRow>>(emptyList()) }
    var errorMsg by remember { mutableStateOf<String?>(null) }
    var isBusy by remember { mutableStateOf(false) }
    var showEnrollDialog by remember { mutableStateOf(false) }
    var joinToken by remember { mutableStateOf("") }
    var deviceName by remember { mutableStateOf(Build.MODEL ?: "android-device") }
    var exitExpanded by remember { mutableStateOf(false) }

    val connected by WirebeamVpnService.connected.collectAsState()

    val startVpn: () -> Unit = {
        if (configJson != null) {
            val intent = Intent(context, WirebeamVpnService::class.java).apply {
                action = WirebeamVpnService.ACTION_CONNECT
                putExtra(WirebeamVpnService.EXTRA_EXIT_NODE, activeExitNode)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }
    }

    val vpnPrepareLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { res ->
        if (res.resultCode == Activity.RESULT_OK) {
            startVpn()
        }
    }

    LaunchedEffect(connected) {
        while (connected) {
            val raw = withContext(Dispatchers.IO) { WirebeamVpnService.currentStatusJson() }
            runCatching {
                val obj = JSONObject(raw)
                val stats = obj.optJSONObject("stats")
                val arr = obj.optJSONArray("peers")
                val list = mutableListOf<PeerRow>()
                if (arr != null) {
                    for (i in 0 until arr.length()) {
                        val p = arr.getJSONObject(i)
                        val id = p.optString("id")
                        val path = stats?.optJSONObject(id)?.optString("path", "") ?: ""
                        list.add(
                            PeerRow(
                                id = id,
                                name = p.optString("name"),
                                ipv4 = p.optString("ipv4_cidr").substringBefore("/"),
                                online = p.optBoolean("online"),
                                isExitNode = p.optBoolean("is_exit_node"),
                                path = path,
                            ),
                        )
                    }
                }
                peers = list
            }
            delay(2500)
        }
    }

    val parsedCfg = remember(configJson) { configJson?.let { runCatching { JSONObject(it) }.getOrNull() } }
    val exitNodes = peers.filter { it.isExitNode }

    Column(modifier = Modifier.fillMaxSize().padding(20.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
        Text("Wirebeam", style = MaterialTheme.typography.headlineMedium)

        if (parsedCfg == null) {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text("Connect to your Wirebeam mesh", style = MaterialTheme.typography.titleMedium)
                    Text("Paste a Setup Key join token (wb_join_...) from the dashboard to enroll this device.")
                    Button(onClick = { showEnrollDialog = true }) {
                        Text("Enroll with Join Token")
                    }
                }
            }
        } else {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(if (connected) "Connected" else "Disconnected", style = MaterialTheme.typography.titleMedium)
                            Text(
                                "${parsedCfg.optString("node_name")}.${parsedCfg.optString("dns_suffix")}",
                                style = MaterialTheme.typography.bodySmall,
                            )
                            Text(
                                parsedCfg.optString("ipv4_cidr").substringBefore("/"),
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                        Switch(
                            checked = connected,
                            onCheckedChange = { wantOn ->
                                if (wantOn) {
                                    val prep = VpnService.prepare(context)
                                    if (prep != null) vpnPrepareLauncher.launch(prep) else startVpn()
                                } else {
                                    context.startService(
                                        Intent(context, WirebeamVpnService::class.java).apply {
                                            action = WirebeamVpnService.ACTION_DISCONNECT
                                        },
                                    )
                                }
                            },
                        )
                    }
                }
            }

            // Exit Node selector (Static IP egress)
            Box {
                val label = exitNodes.firstOrNull { it.id == activeExitNode }?.let { "${it.name} (${it.ipv4})" }
                    ?: "Off (split mesh)"
                OutlinedButton(onClick = { exitExpanded = true }, modifier = Modifier.fillMaxWidth()) {
                    Text("Exit Node: $label")
                }
                DropdownMenu(expanded = exitExpanded, onDismissRequest = { exitExpanded = false }) {
                    DropdownMenuItem(
                        text = { Text("Off (split mesh)") },
                        onClick = {
                            exitExpanded = false
                            activeExitNode = null
                            prefs.edit().remove("active_exit_node").apply()
                            if (connected) {
                                context.startService(
                                    Intent(context, WirebeamVpnService::class.java).apply {
                                        action = WirebeamVpnService.ACTION_SET_EXIT_NODE
                                    },
                                )
                            }
                        },
                    )
                    exitNodes.forEach { node ->
                        DropdownMenuItem(
                            text = { Text("${node.name} (${node.ipv4})") },
                            onClick = {
                                exitExpanded = false
                                activeExitNode = node.id
                                prefs.edit().putString("active_exit_node", node.id).apply()
                                if (connected) {
                                    context.startService(
                                        Intent(context, WirebeamVpnService::class.java).apply {
                                            action = WirebeamVpnService.ACTION_SET_EXIT_NODE
                                            putExtra(WirebeamVpnService.EXTRA_EXIT_NODE, node.id)
                                        },
                                    )
                                }
                            },
                        )
                    }
                }
            }

            Text("Peers (${peers.size})", style = MaterialTheme.typography.titleSmall)
            LazyColumn(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                items(peers, key = { it.id }) { peer ->
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Row(modifier = Modifier.padding(12.dp).fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(if (peer.isExitNode) "${peer.name} · EXIT" else peer.name)
                                Text(peer.ipv4, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                            }
                            Text(if (peer.online) (peer.path.ifBlank { "online" }) else "offline", style = MaterialTheme.typography.labelSmall)
                        }
                    }
                }
            }

            TextButton(onClick = {
                context.startService(
                    Intent(context, WirebeamVpnService::class.java).apply { action = WirebeamVpnService.ACTION_DISCONNECT },
                )
                SecureConfigStore.clear(prefs)
                prefs.edit().remove("active_exit_node").apply()
                configJson = null
                activeExitNode = null
                peers = emptyList()
            }) {
                Text("Sign Out")
            }
        }

        errorMsg?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
    }

    if (showEnrollDialog) {
        AlertDialog(
            onDismissRequest = { if (!isBusy) showEnrollDialog = false },
            title = { Text("Enroll Device") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = joinToken,
                        onValueChange = { joinToken = it },
                        label = { Text("wb_join_...") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(
                            keyboardType = KeyboardType.Password,
                            autoCorrectEnabled = false,
                        ),
                    )
                    OutlinedTextField(value = deviceName, onValueChange = { deviceName = it }, label = { Text("Device name") })
                }
            },
            confirmButton = {
                Button(
                    enabled = !isBusy && joinToken.trim().isNotEmpty(),
                    onClick = {
                        isBusy = true
                        errorMsg = null
                        scope.launch {
                            val raw = withContext(Dispatchers.IO) {
                                WirebeamNative.enrollJoinToken(joinToken.trim(), deviceName.trim())
                            }
                            val obj = runCatching { JSONObject(raw) }.getOrNull()
                            if (obj?.optBoolean("ok") == true) {
                                val cfg = obj.getJSONObject("config").toString()
                                SecureConfigStore.save(prefs, cfg)
                                configJson = cfg
                                joinToken = ""
                                showEnrollDialog = false
                            } else {
                                errorMsg = obj?.optString("error", "Enrollment failed.") ?: "Enrollment failed."
                            }
                            isBusy = false
                        }
                    },
                ) { Text(if (isBusy) "Joining..." else "Join") }
            },
            dismissButton = {
                TextButton(enabled = !isBusy, onClick = { showEnrollDialog = false }) { Text("Cancel") }
            },
        )
    }
}
