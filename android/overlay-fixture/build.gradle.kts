plugins {
    alias(libs.plugins.android.application)
}

// A test tool for attended checks. The Remozio app does not depend on it, and it has no release build.
android {
    namespace = "dev.sebastiano.remozio.overlayfixture"
    compileSdk = 37
    buildToolsVersion = "37.0.0"
    defaultConfig {
        applicationId = "dev.sebastiano.remozio.overlayfixture"
        minSdk = 37
        targetSdk = 37
        versionCode = 1
        versionName = "1"
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_21
        targetCompatibility = JavaVersion.VERSION_21
    }
}

androidComponents {
    beforeVariants(selector().withBuildType("release")) { it.enable = false }
}

kotlin { jvmToolchain(21) }
