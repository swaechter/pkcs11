rootProject.name = "pkcs11"

include("pkcs11-cli")
include("pkcs11-library")
include("pkcs11-testing")

dependencyResolutionManagement {
    versionCatalogs {
        create("libraries") {
            // Plugins
            plugin("shadow", "com.gradleup.shadow").version("9.6.1")

            // Testing (General)
            library("junit-api", "org.junit.jupiter:junit-jupiter-api:6.1.3")
            library("junit-engine", "org.junit.jupiter:junit-jupiter-engine:6.1.3")
            library("junit-platform-launcher", "org.junit.platform:junit-platform-launcher:6.1.3")

            // Testing (PDF signing)
            library("slf4j-nop", "org.slf4j:slf4j-nop:2.0.20")
            library("itext-kernel", "com.itextpdf:kernel:9.8.1")
            library("itext-io", "com.itextpdf:io:9.8.1")
            library("itext-layout", "com.itextpdf:layout:9.8.1")
            library("itext-sign", "com.itextpdf:sign:9.8.1")
            library("itext-bouncycastle", "com.itextpdf:bouncy-castle-adapter:9.8.1")
        }
    }
}
