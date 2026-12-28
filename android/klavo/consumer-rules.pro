# Klavo Android SDK ProGuard / R8 consumer rules
-keep class io.klavo.sdk.KlavoPrincipal { *; }
-keep class io.klavo.sdk.KlavoActor { *; }
-keep class io.klavo.sdk.KlavoSession { *; }
-keep class io.klavo.sdk.KlavoAuthState { *; }
-keep class io.klavo.sdk.KlavoAuthException { *; }
