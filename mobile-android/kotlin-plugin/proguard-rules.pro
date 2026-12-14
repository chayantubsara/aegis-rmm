# Keep JNI bridge methods called from Rust (`libaegis_core.so`)
-keep class com.aegis.rmm.RustCoreBridge { *; }
-keep class com.aegis.rmm.ScreenCaptureService { *; }
-keep class com.aegis.rmm.RemoteControlAccessibilityService { *; }
