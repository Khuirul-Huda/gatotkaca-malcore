plugins {
    kotlin("jvm") version "1.9.23"
    `maven-publish`
}

group = "id.my.khuirulhuda.lib.gatotkaca"
version = "1.0.0"

repositories {
    mavenCentral()
    maven("https://jitpack.io")
}

java {
    toolchain {
        languageVersion.set(org.gradle.jvm.toolchain.JavaLanguageVersion.of(21))
    }
}

kotlin {
    jvmToolchain(21)
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            from(components["java"])
        }
    }
}

dependencies {
    implementation("com.github.zhkl0228:unidbg-android:0.9.9")
    implementation("org.slf4j:slf4j-api:2.0.9")
    compileOnly("id.my.khuirulhuda.lib:liteapkparser:1.0.0")
    
    testImplementation("org.slf4j:slf4j-simple:2.0.9")
    testImplementation(kotlin("test"))
    testImplementation("id.my.khuirulhuda.lib:liteapkparser:1.0.0")
}

tasks.test {
    useJUnitPlatform()
    
    // 2GB heap — required to load and emulate multiple native .so files from large APKs
    maxHeapSize = "2g"
    
    // Ensure temporary files (like extracted native unicorn library)
    // are stored in a writable and executable location within the workspace
    val tmpDir = file("${project.layout.buildDirectory.get().asFile}/tmp")
    tmpDir.mkdirs()
    systemProperty("java.io.tmpdir", tmpDir.absolutePath)
}
