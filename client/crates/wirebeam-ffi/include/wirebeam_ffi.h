#ifndef WIREBEAM_FFI_H
#define WIREBEAM_FFI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Opaque handle to a running mobile Wirebeam tunnel engine. */
typedef struct WirebeamTunnel WirebeamTunnel;

/** Callback invoked when a decrypted inbound IPv4 packet is ready for the OS tunnel. */
typedef void (*WirebeamPacketCallback)(void *ctx, const uint8_t *data, size_t len);

/** Returns a static null-terminated version string for mobile FFI callers. */
const char *wirebeam_version(void);

/**
 * Generates a Curve25519 public key (base64).
 * The caller must free the returned string with `wirebeam_free_string`.
 */
char *wirebeam_generate_public_key(void);

/** Frees a string previously returned by Wirebeam FFI. */
void wirebeam_free_string(char *ptr);

/** Validates a non-empty UTF-8 tag (max 32 bytes). */
bool wirebeam_validate_tag(const char *input);

/**
 * Enrolls this device using a `wb_join_...` token.
 * Returns JSON: `{"ok":true,"config":{...}}` or `{"ok":false,"error":"..."}`.
 * Caller must free the returned string with `wirebeam_free_string`.
 */
char *wirebeam_enroll_join_token(const char *join_token, const char *device_name, const char *os_name);

/** Starts a mobile tunnel engine attached to an OS TUN file descriptor (Android VpnService). */
WirebeamTunnel *wirebeam_tunnel_start_fd(const char *config_json, int32_t tun_fd, const char *exit_node);

/**
 * Starts a mobile tunnel engine using packet callbacks (iOS NEPacketTunnelProvider).
 * `on_packet` must remain valid and thread-safe until `wirebeam_tunnel_stop` returns,
 * and must not synchronously call `wirebeam_tunnel_stop` on the same handle.
 */
WirebeamTunnel *wirebeam_tunnel_start_callbacks(
    const char *config_json,
    const char *exit_node,
    WirebeamPacketCallback on_packet,
    void *ctx
);

/** Pushes an outbound raw IPv4 packet from iOS packetFlow into the Rust engine. */
bool wirebeam_tunnel_push_packet(WirebeamTunnel *handle, const uint8_t *data, size_t len);

/** Sets or clears (NULL / "" / "off") the active exit node on a running tunnel handle. */
bool wirebeam_tunnel_set_exit_node(WirebeamTunnel *handle, const char *peer_name_or_id);

/** Returns live MeshState JSON for a running tunnel. Free with `wirebeam_free_string`. */
char *wirebeam_tunnel_status_json(WirebeamTunnel *handle);

/**
 * Stops and frees a running WirebeamTunnel handle.
 * Blocks until any in-flight `on_packet` callback returns and joins TUN I/O threads.
 */
void wirebeam_tunnel_stop(WirebeamTunnel *handle);

#ifdef __cplusplus
}
#endif

#endif /* WIREBEAM_FFI_H */
