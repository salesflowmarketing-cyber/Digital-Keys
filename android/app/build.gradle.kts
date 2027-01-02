plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "app.digitalkeys"
    compileSdk = 35

    defaultConfig {
        applicationId = "app.digitalkeys"
        // 30 = setUserAuthenticationParameters() (per-use timeout + authenticator
        // types), the core of the biometric binding. Android 11.
        minSdk = 30
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
        debug {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
}

dependencies {
    // BiometricPrompt (androidx) — the only framework UI we need.
    implementation("androidx.biometric:biometric:1.2.0-alpha05")
    // EncryptedSharedPreferences for local config (control token, URL).
    implementation("androidx.security:security-crypto:1.1.0-alpha06")
    implementation("androidx.core:core-ktx:1.13.1")
    // FragmentActivity — androidx.biometric's prompt is hosted by one.
    implementation("androidx.fragment:fragment-ktx:1.8.3")

    testImplementation("org.json:json:20240303")
    testImplementation("junit:junit:4.13.2")
}
