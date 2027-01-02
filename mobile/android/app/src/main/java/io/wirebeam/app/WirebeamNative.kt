package io.wirebeam.app

/**
 * JNI bindings to `libwirebeam_ffi.so` built by `packaging/android/build-android-libs.sh`.
 */
object WirebeamNative {
    init {
        System.loadLibrary("wirebeam_ffi")
    }

    external fun version(): String

    external fun enrollJoinToken(joinToken: String, deviceName: String): String

    external fun startTunnelFd(configJson: String, tunFd: Int, exitNode: String?): Long

    external fun setExitNode(handle: Long, exitNode: String?): Boolean

    external fun getStatusJson(handle: Long): String

    external fun stopTunnel(handle: Long)
}
