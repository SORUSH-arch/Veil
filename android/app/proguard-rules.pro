# Veil Android ProGuard / R8 rules
-keep class dev.veil.android.IShellService { *; }
-keep class dev.veil.android.IShellService$Stub { *; }
-keep class dev.veil.android.platform.ShizukuShellUserService { *; }

-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.AnnotationsKt
-keepclassmembers class kotlinx.serialization.json.** {
    *** Companion;
}
-keepclasseswithmembers class kotlinx.serialization.json.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class dev.veil.android.core.**$$serializer { *; }
-keepclassmembers class dev.veil.android.core.** {
    *** Companion;
}
-keepclasseswithmembers class dev.veil.android.core.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class dev.veil.android.platform.**$$serializer { *; }
-keepclassmembers class dev.veil.android.platform.** {
    *** Companion;
}
-keepclasseswithmembers class dev.veil.android.platform.** {
    kotlinx.serialization.KSerializer serializer(...);
}
# Preserve JNI entrypoints for MIT hev-socks5-tunnel native library and VPN serializers.
-keep class hev.htproxy.** { *; }
-keepattributes JavascriptInterface
-keepclassmembers class dev.veil.android.vpn.WebViewFxaExchanger** {
    @android.webkit.JavascriptInterface <methods>;
}
-keep,includedescriptorclasses class dev.veil.android.vpn.**$$serializer { *; }
-keepclassmembers class dev.veil.android.vpn.** {
    *** Companion;
}
-keepclasseswithmembers class dev.veil.android.vpn.** {
    kotlinx.serialization.KSerializer serializer(...);
}
