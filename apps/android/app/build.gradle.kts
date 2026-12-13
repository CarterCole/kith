plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "com.cartercole.kith"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.cartercole.kith"
        // A key that needs a strong biometric for every signature
        // (setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)) needs Android 11.
        minSdk = 30
        targetSdk = 35
        versionCode = 1
        versionName = "0.8.0"
        ndk { abiFilters += listOf("arm64-v8a", "x86_64") }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            // Sideloaded for now: signed with the debug key unless a release key is set up.
            signingConfig = signingConfigs.getByName("debug")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    buildFeatures { compose = true }
}

// The Rust core and its Kotlin bindings come from crates/kith-mobile; build-rust.sh makes
// both. Fail early with the fix rather than with a missing class.
val rustCore = file("src/main/java/uniffi/kith_mobile/kith_mobile.kt")
tasks.named("preBuild") {
    doFirst {
        if (!rustCore.exists()) {
            throw GradleException("Run apps/android/build-rust.sh first: it builds crates/kith-mobile for Android and its Kotlin bindings.")
        }
    }
}

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2024.12.01")
    implementation(composeBom)
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.fragment:fragment-ktx:1.8.5")
    implementation("androidx.biometric:biometric:1.1.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    // UniFFI's Kotlin bindings call the Rust library through JNA.
    implementation("net.java.dev.jna:jna:5.15.0@aar")
    // Scans the QR code of a sign-in by phone, in Play services' own UI: no camera permission.
    implementation("com.google.android.gms:play-services-code-scanner:16.1.0")
}
