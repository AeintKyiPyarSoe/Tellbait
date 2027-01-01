plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
    id("com.chaquo.python")
}

// The PC and Android versions share one version number and one scanning engine
val projectRoot = rootDir.parentFile
val (major, minor, patch) = Regex("""PROJECT_VERSION: str = "(\d+)\.(\d+)\.(\d+)"""")
    .find(projectRoot.resolve("backend/config.py").readText())!!.destructured

android {
    namespace = "io.github.aeintkyipyarsoe.tellbait"
    compileSdk = 36

    defaultConfig {
        applicationId = "io.github.aeintkyipyarsoe.tellbait"
        minSdk = 24
        targetSdk = 36
        versionName = "$major.$minor.$patch"
        versionCode = major.toInt() * 10000 + minor.toInt() * 100 + patch.toInt()
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        ndk {
            // -Pabis=arm64-v8a makes a much smaller app that runs on almost every phone since 2017
            abiFilters += (findProperty("abis") as String? ?: "arm64-v8a,armeabi-v7a,x86_64").split(",")
        }
    }

    buildFeatures {
        compose = true
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    sourceSets.getByName("main") {
        assets.srcDir(projectRoot.resolve("samples/images"))
    }
    packaging {
        // Compressed libraries make the download much smaller
        jniLibs.useLegacyPackaging = true
    }
    lint {
        abortOnError = true
        checkReleaseBuilds = true
        // Updating a version is a decision, not an error
        disable += listOf("GradleDependency", "AndroidGradlePluginVersion", "NewerVersionAvailable", "OldTargetApi")
    }
}

val copyEngine = tasks.register<Sync>("copyEngine") {
    description = "Copies the scanning engine from ../backend"
    from(projectRoot.resolve("backend")) {
        into("backend")
        exclude("**/__pycache__/**", "main.py", "routers/feedback.py", "routers/samples.py")
    }
    into(layout.buildDirectory.dir("engine"))
}

chaquopy {
    defaultConfig {
        version = "3.10"
        pip {
            install("-r", "requirements.txt")
        }
        pyc {
            src = true
            pip = true
        }
    }
    sourceSets.getByName("main") {
        srcDir(layout.buildDirectory.dir("engine").get().asFile)
    }
}

tasks.configureEach {
    if (name.startsWith("merge") && name.endsWith("PythonSources")) dependsOn(copyEngine)
}

dependencies {
    implementation("com.microsoft.onnxruntime:onnxruntime-android:1.22.0")

    implementation(platform("androidx.compose:compose-bom:2025.10.01"))
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.activity:activity-compose:1.11.0")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.9.4")

    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    androidTestImplementation("androidx.test:runner:1.7.0")
}
