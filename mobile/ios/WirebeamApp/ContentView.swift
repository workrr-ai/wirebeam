import SwiftUI

struct ContentView: View {
    @EnvironmentObject private var store: WirebeamStore
    @State private var showEnrollSheet = false
    @State private var joinTokenInput = ""
    @State private var deviceNameInput = ""

    var body: some View {
        NavigationStack {
            List {
                if let cfg = store.config {
                    Section {
                        VStack(alignment: .leading, spacing: 10) {
                            HStack {
                                Circle()
                                    .fill(store.isConnected ? Color.green : Color.secondary.opacity(0.5))
                                    .frame(width: 10, height: 10)
                                Text(store.isConnected ? "Connected" : "Disconnected")
                                    .font(.headline)
                                Spacer()
                                Toggle("", isOn: Binding(
                                    get: { store.isConnected },
                                    set: { _ in Task { await store.toggleConnection() } }
                                ))
                                .labelsHidden()
                                .disabled(store.isBusy)
                            }
                            Text("\(cfg.node_name).\(cfg.dns_suffix)")
                                .font(.caption)
                                .foregroundColor(.secondary)
                            Text(cfg.ipv4)
                                .font(.system(.subheadline, design: .monospaced))
                        }
                        .padding(.vertical, 4)
                    }

                    Section("Exit Node (Static IP)") {
                        Picker("Exit Node", selection: Binding(
                            get: { store.activeExitNodeId ?? "" },
                            set: { val in
                                Task { await store.selectExitNode(val.isEmpty ? nil : val) }
                            }
                        )) {
                            Text("Off (split mesh)").tag("")
                            ForEach(store.availableExitNodes) { node in
                                Text("\(node.name) (\(node.ipv4))").tag(node.id)
                            }
                        }
                    }

                    Section("Peers (\(store.peers.count))") {
                        if store.peers.isEmpty {
                            Text(store.isConnected ? "Waiting for peers..." : "Connect to view mesh peers.")
                                .foregroundColor(.secondary)
                        } else {
                            ForEach(store.peers) { peer in
                                HStack {
                                    Circle()
                                        .fill(peer.online ? Color.green : Color.gray.opacity(0.4))
                                        .frame(width: 8, height: 8)
                                    VStack(alignment: .leading, spacing: 2) {
                                        HStack(spacing: 6) {
                                            Text(peer.name)
                                            if peer.is_exit_node == true {
                                                Text("EXIT")
                                                    .font(.caption2.bold())
                                                    .padding(.horizontal, 5)
                                                    .padding(.vertical, 1)
                                                    .background(Color.accentColor.opacity(0.18))
                                                    .cornerRadius(4)
                                            }
                                        }
                                        Text(peer.ipv4)
                                            .font(.system(.caption, design: .monospaced))
                                            .foregroundColor(.secondary)
                                    }
                                    Spacer()
                                    if let st = store.peerStats[peer.id] {
                                        Text(st.path.capitalized)
                                            .font(.caption2)
                                            .foregroundColor(.secondary)
                                    }
                                }
                            }
                        }
                    }

                    Section {
                        Button("Sign Out", role: .destructive) {
                            Task { await store.signOut() }
                        }
                    }
                } else {
                    Section {
                        VStack(alignment: .leading, spacing: 12) {
                            Text("Connect to your Wirebeam mesh")
                                .font(.title3.bold())
                            Text("Paste a Setup Key join token (wb_join_...) from the Wirebeam dashboard to enroll this device.")
                                .font(.subheadline)
                                .foregroundColor(.secondary)
                            Button("Enroll with Join Token") {
                                showEnrollSheet = true
                            }
                            .buttonStyle(.borderedProminent)
                        }
                        .padding(.vertical, 8)
                    }
                }

                if let err = store.errorMessage {
                    Section {
                        Text(err)
                            .font(.footnote)
                            .foregroundColor(.red)
                    }
                }
            }
            .navigationTitle("Wirebeam")
            .sheet(isPresented: $showEnrollSheet) {
                NavigationStack {
                    Form {
                        Section("Join Token") {
                            SecureField("wb_join_...", text: $joinTokenInput)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                        }
                        Section("Device Name (optional)") {
                            TextField("iphone", text: $deviceNameInput)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                        }
                    }
                    .navigationTitle("Enroll Device")
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("Cancel") { showEnrollSheet = false }
                        }
                        ToolbarItem(placement: .confirmationAction) {
                            Button(store.isBusy ? "Joining..." : "Join") {
                                Task {
                                    let ok = await store.enroll(joinToken: joinTokenInput, deviceName: deviceNameInput)
                                    if ok {
                                        joinTokenInput = ""
                                        showEnrollSheet = false
                                    }
                                }
                            }
                            .disabled(store.isBusy || joinTokenInput.trimmingCharacters(in: .whitespaces).isEmpty)
                        }
                    }
                }
            }
        }
    }
}
