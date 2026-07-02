# Gatotkaca Malcore

**Gatotkaca Malcore** is a lightweight, hybrid Android static-dynamic malware analysis sandbox designed to execute on resource-constrained environments (without requiring heavy emulator VMs, Zygote processes, or UI graphics cards).

It combines **Unidbg-based native `.so` library emulation** with **optional static DEX deobfuscation** to analyze 100% of the Android malware surface in under 30 seconds.

---

## Key Features

1. **Hybrid Analysis Pipeline:**
   * **DEX/Java Layer (Static):** Reflectively resolves and invokes `liteapkparser` (if present on the classpath) to deobfuscate XOR/AES strings, extract permissions, check structural signatures, and pull out C2/Telegram bot tokens.
   * **Native `.so` Layer (Dynamic):** Emulates ARM/ARM64 machine code inside the Unicorn engine, intercepts JNI boundary interactions, and handles anti-analysis hooks.
2. **Stable Emulation & Clean Timeouts:**
   * Uses a single-threaded Unicorn `BlockHook` framework to enforce synchronous timeouts for hanging library loads (`JNI_OnLoad` loops or init functions) and inline Dobby hooks setup, preventing JVM SIGSEGV/double-free crashes.
3. **Qualcomm/Google Framework Filtering:**
   * Automatically blacklists and skips framework-heavy libraries (ARCore, TensorFlow, Voice SDKs, Qualcomm AI drivers) to minimize JVM runtime overhead and avoid OOM errors.
4. **Dynamic Heap Memory Scraper:**
   * Automatically dumps the emulator's memory heap post-execution to extract keys, shell commands, and dynamically decrypted string payloads.

---

## Architecture: Hybrid Static-Dynamic Flow

```mermaid
graph TD
    APK[Target APK File] --> Static[Static Pass: LiteApkParser]
    Static -->|Deobfuscate| Evidence[Decrypt C2s, Telegram Bot Tokens]
    Static -->|Manifest| Perms[Extract Dangerous Permissions & Signatures]
    APK --> Dynamic[Dynamic Pass: Gatotkaca Sandbox]
    Dynamic -->|Blacklist| Skip[Filter Benign Google/Qualcomm Libs]
    Dynamic -->|BlockHook| Loader[Emulate Target .so JNI_OnLoad]
    Dynamic -->|Dobby Hook| Bypass[Spoof System Properties & Sockets]
    Loader -->|Heap Scrape| Heap[Extract In-Memory Decrypted Strings]
    Evidence --> Result[ComprehensiveAnalysisResult]
    Perms --> Result
    Bypass --> Result
    Heap --> Result
```

---

## Unified API Results

The main engine returns a `ComprehensiveAnalysisResult` containing:
* **`status`**: Emulation status (`COMPLETED`, `TIMEOUT`, or `ENGINE_CRASH`).
* **`extractedStrings`**: Consolidated decrypted JNI strings and dynamically scraped heap values.
* **`jniInteractions`**: Details on class loads and JNI registered native methods.
* **`behaviorLogs`**: Consolidated timelines containing property access, filesystem interaction, dynamic JNI registration, and static deobfuscation steps.

---

## Build & Usage

### 1. Compile & Package
```bash
./gradlew build -x test
```

### 2. Run Tests
The test task operates with a configured `2g` JVM Heap Limit:
```bash
./gradlew test --info --no-daemon
```

### 3. Optional Composite Build Integration
To build this project alongside `liteapkparser` in a hybrid pipeline, add the following to your `settings.gradle.kts`:
```kotlin
includeBuild("../liteapkparser") {
    dependencySubstitution {
        substitute(module("id.my.khuirulhuda.lib:liteapkparser:1.0.0")).using(project(":"))
    }
}
```
If present, the sandbox will dynamically resolve it at runtime via reflection, keeping both codebases fully decoupled!
