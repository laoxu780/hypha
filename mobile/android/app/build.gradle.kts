plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

val releaseVersion = rootProject.file("../../Cargo.toml").readLines()
    .first { it.startsWith("version = ") }.substringAfter('"').substringBefore('"')
val (major, minor, patch) = releaseVersion.substringBefore('-').substringBefore('+').split('.').map(String::toInt)
val generatedHypha = layout.buildDirectory.dir("generated/hypha")

android {
    namespace = "io.hypha.android"
    compileSdk = 35
    ndkVersion = "27.2.12479018"

    defaultConfig {
        applicationId = "io.hypha.android"
        minSdk = 26
        targetSdk = 35
        ndk { abiFilters += providers.environmentVariable("HYPHA_ANDROID_ABI").orElse("arm64-v8a").get() }
        versionCode = major * 1_000_000 + minor * 1_000 + patch
        versionName = releaseVersion
    }

    buildFeatures { compose = true; buildConfig = true }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    sourceSets.named("main") {
        java.srcDir(generatedHypha.map { it.dir("kotlin") })
        jniLibs.srcDir(generatedHypha.map { it.dir("jniLibs") })
    }

    val keystore = providers.environmentVariable("HYPHA_ANDROID_KEYSTORE").orNull
    if (!keystore.isNullOrBlank()) {
        val release = signingConfigs.create("production") {
            storeFile = file(keystore)
            storePassword = providers.environmentVariable("HYPHA_ANDROID_STORE_PASSWORD").get()
            keyAlias = providers.environmentVariable("HYPHA_ANDROID_KEY_ALIAS").get()
            keyPassword = providers.environmentVariable("HYPHA_ANDROID_KEY_PASSWORD").get()
        }
        buildTypes.getByName("release").signingConfig = release
    }
}

val buildHyphaNative by tasks.registering(Exec::class) {
    workingDir(rootProject.projectDir)
    executable = "bash"
    args("build_native.sh", generatedHypha.get().asFile.absolutePath)
    inputs.files(rootProject.file("../../Cargo.toml"), rootProject.fileTree("../../crates") {
        include("**/Cargo.toml", "**/Cargo.lock", "**/src/**", "**/uniffi.toml")
        exclude("**/target/**")
    })
    inputs.property("androidAbi", providers.environmentVariable("HYPHA_ANDROID_ABI").orElse("arm64-v8a"))
    outputs.dir(generatedHypha)
}

tasks.named("preBuild") { dependsOn(buildHyphaNative) }

dependencies {
    implementation(platform("androidx.compose:compose-bom:2025.05.01"))
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.activity:activity-compose:1.10.1")
    implementation("androidx.core:core-ktx:1.16.0")
    implementation("androidx.camera:camera-camera2:1.4.2")
    implementation("androidx.camera:camera-lifecycle:1.4.2")
    implementation("androidx.camera:camera-view:1.4.2")
    implementation("com.google.zxing:core:3.5.3")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.9.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.8.1")
    implementation("net.java.dev.jna:jna:5.17.0@aar")
    testImplementation("junit:junit:4.13.2")
}
