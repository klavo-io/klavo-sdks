plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.android")
    id("maven-publish")
    id("signing")
}

group = "io.klavo"
version = "1.0.0"

android {
    namespace = "io.klavo.sdk"
    compileSdk = 35

    defaultConfig {
        minSdk = 24
        consumerProguardFiles("consumer-rules.pro")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }

    publishing {
        singleVariant("release") {
            withSourcesJar()
            withJavadocJar()
        }
    }
}

dependencies {
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    implementation("androidx.browser:browser:1.8.0")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.9.0")
    testImplementation("org.json:json:20240303")
}

afterEvaluate {
    publishing {
        publications {
            create<MavenPublication>("release") {
                from(components["release"])
                groupId = "io.klavo"
                artifactId = "klavo-android"
                version = "1.0.0"
                pom {
                    name.set("Klavo Android SDK")
                    description.set("Official Klavo OAuth 2.1 / OIDC SDK for Android with AndroidKeyStore AES-256-GCM")
                    url.set("https://docs.klavo.io/sdks/mobile-and-desktop")
                    licenses {
                        license {
                            name.set("MIT License")
                            url.set("https://opensource.org/licenses/MIT")
                        }
                    }
                    developers {
                        developer {
                            id.set("klavo-contributors")
                            name.set("Klavo Contributors")
                            email.set("dev@klavo.io")
                            organization.set("Klavo")
                            organizationUrl.set("https://klavo.io")
                        }
                    }
                    scm {
                        connection.set("scm:git:git://github.com/klavo-io/klavo-sdks.git")
                        developerConnection.set("scm:git:ssh://github.com/klavo-io/klavo-sdks.git")
                        url.set("https://github.com/klavo-io/klavo-sdks/tree/main/android")
                    }
                }
            }
        }
    }

    val signingKey = System.getenv("SIGNING_KEY") ?: findProperty("signingKey") as String?
    val signingPassword = System.getenv("SIGNING_PASSWORD") ?: findProperty("signingPassword") as String?
    if (!signingKey.isNullOrBlank()) {
        signing {
            useInMemoryPgpKeys(signingKey, signingPassword ?: "")
            sign(publishing.publications["release"])
        }
    }
}
