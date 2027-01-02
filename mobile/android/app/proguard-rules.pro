# Keep JNI bridge class and native entrypoints referenced from libwirebeam_ffi.so.
-keep class io.wirebeam.app.WirebeamNative {
    public native <methods>;
    static <init>();
}
-keepclasseswithmembernames class * {
    native <methods>;
}
