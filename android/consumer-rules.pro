# JNI looks these up by name.
-keep class org.tgapir.NativeClient { native <methods>; }
-keep interface org.tgapir.NativeClient$Callback { *; }
