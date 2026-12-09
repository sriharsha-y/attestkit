plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.android")
    id("maven-publish")
    id("signing")
}

android {
    namespace = "io.github.sriharshay.attestkit"
    compileSdk = 36

    defaultConfig {
        minSdk = 24
        consumerProguardFiles("consumer-rules.pro")
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    publishing {
        singleVariant("release") {
            withSourcesJar()
            withJavadocJar()
        }
    }
}

kotlin {
    // The Kotlin plugin otherwise adds kotlin-stdlib at its own version (2.3.x) to the published POM,
    // which would force a newer stdlib, and its newer metadata, onto apps on older Kotlin compilers.
    coreLibrariesVersion = "2.1.21"
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
        // Keep the published metadata readable by apps on older Kotlin compilers.
        languageVersion.set(org.jetbrains.kotlin.gradle.dsl.KotlinVersion.KOTLIN_2_1)
        apiVersion.set(org.jetbrains.kotlin.gradle.dsl.KotlinVersion.KOTLIN_2_1)
    }
}

dependencies {
    // Versions are pinned; check for newer releases before publishing. Library dependencies set a
    // floor for apps (compileSdk, Kotlin), so they stay at the newest versions that don't raise it.
    implementation("com.google.android.play:integrity:1.6.0")
    // 1.10.2 is the newest line built with Kotlin 2.1, matching apiVersion above.
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-play-services:1.10.2")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    // biometric 1.4.0 requires apps to compile against API 36.1; stay on 1.1.0 until 0.2.
    api("androidx.biometric:biometric:1.1.0")
    api("androidx.fragment:fragment:1.8.9")

    testImplementation("junit:junit:4.13.2")
}

publishing {
    publications {
        register<MavenPublication>("release") {
            groupId = property("GROUP") as String
            artifactId = "attestkit-android"
            version = property("VERSION_NAME") as String
            afterEvaluate { from(components["release"]) }
            pom {
                name.set("AttestKit for Android")
                description.set("Google Play Integrity and Android Key Attestation for Android apps: attested hardware keys, request signing and integrity tokens.")
                url.set("https://github.com/sriharsha-y/attestkit")
                licenses {
                    license {
                        name.set("Apache-2.0")
                        url.set("https://www.apache.org/licenses/LICENSE-2.0")
                    }
                }
                developers {
                    developer {
                        id.set("sriharsha-y")
                        name.set("Harsha Yarabarla")
                        url.set("https://github.com/sriharsha-y")
                    }
                }
                scm {
                    url.set("https://github.com/sriharsha-y/attestkit")
                    connection.set("scm:git:https://github.com/sriharsha-y/attestkit.git")
                    developerConnection.set("scm:git:ssh://git@github.com/sriharsha-y/attestkit.git")
                }
            }
        }
    }
    repositories {
        // A local Maven-layout folder that the release workflow zips and uploads
        // to the Maven Central Publisher API.
        maven {
            name = "centralBundle"
            url = uri(layout.buildDirectory.dir("central-bundle"))
        }
    }
}

// Maven Central requires a .asc signature for every file. Signing runs only when
// the key is provided (the release workflow passes it as
// ORG_GRADLE_PROJECT_signingInMemoryKey), so local and CI builds need no key.
val signingKey = providers.gradleProperty("signingInMemoryKey").orNull
if (signingKey != null) {
    signing {
        useInMemoryPgpKeys(signingKey, providers.gradleProperty("signingInMemoryKeyPassword").orNull)
        sign(publishing.publications["release"])
    }
}
