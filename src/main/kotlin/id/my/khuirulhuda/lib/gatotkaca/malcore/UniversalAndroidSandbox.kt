package id.my.khuirulhuda.lib.gatotkaca.malcore

import com.github.unidbg.AndroidEmulator
import com.github.unidbg.Emulator
import com.github.unidbg.Module
import com.github.unidbg.arm.HookStatus
import com.github.unidbg.arm.context.Arm32RegisterContext
import com.github.unidbg.arm.context.Arm64RegisterContext
import com.github.unidbg.arm.context.RegisterContext
import com.github.unidbg.file.FileResult
import com.github.unidbg.file.IOResolver
import com.github.unidbg.file.linux.AndroidFileIO
import com.github.unidbg.linux.file.ByteArrayFileIO
import com.github.unidbg.hook.HookContext
import com.github.unidbg.hook.ReplaceCallback
import com.github.unidbg.hook.hookzz.Dobby
import com.github.unidbg.linux.android.AndroidEmulatorBuilder
import com.github.unidbg.linux.android.AndroidResolver
import com.github.unidbg.linux.android.SystemPropertyHook
import com.github.unidbg.linux.android.SystemPropertyProvider
import com.github.unidbg.linux.android.dvm.*
import com.github.unidbg.linux.android.dvm.array.ArrayObject
import com.github.unidbg.memory.MemoryMap
import com.github.unidbg.pointer.UnidbgPointer
import org.slf4j.LoggerFactory
import unicorn.Arm64Const
import unicorn.ArmConst
import java.io.File
import java.util.Collections
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.zip.ZipFile

class UniversalAndroidSandbox : UniversalApkSandbox {
    
    companion object {
        private val companionLogger = LoggerFactory.getLogger(UniversalAndroidSandbox::class.java)
        
        init {
            try {
                val osName = System.getProperty("os.name").lowercase()
                val osArch = System.getProperty("os.arch").lowercase()
                val resourcePath = when {
                    osName.contains("linux") && (osArch.contains("amd64") || osArch.contains("x86_64")) -> "/natives/linux_64/libunicorn_java.so"
                    osName.contains("linux") && osArch.contains("aarch64") -> "/natives/linux_arm64/libunicorn_java.so"
                    osName.contains("windows") && (osArch.contains("amd64") || osArch.contains("x86_64")) -> "/natives/windows_64/unicorn_java.dll"
                    osName.contains("mac") -> "/natives/osx_64/libunicorn_java.dylib"
                    else -> null
                }
                
                if (resourcePath != null) {
                    val tmpDirPath = System.getProperty("java.io.tmpdir") ?: "build/tmp"
                    val tempDir = File(tmpDirPath).apply { mkdirs() }
                    
                    // Compile dummy resolver if on Linux to fix Fedora/RHEL Bind Now undefined symbol issues
                    if (osName.contains("linux")) {
                        try {
                            val dummyCFile = File(tempDir, "libunicorn_dummy.c")
                            val dummySoFile = File(tempDir, "libunicorn_dummy.so")
                            
                            val dummyCode = """
                                #define _GNU_SOURCE
                                #include <stdint.h>
                                #include <stdlib.h>
                                #include <time.h>

                                // Dummy TCG helpers
                                int32_t helper_div_i32(int32_t a, int32_t b) { return b ? (a / b) : 0; }
                                int32_t helper_rem_i32(int32_t a, int32_t b) { return b ? (a % b) : 0; }
                                uint32_t helper_divu_i32(uint32_t a, uint32_t b) { return b ? (a / b) : 0; }
                                uint32_t helper_remu_i32(uint32_t a, uint32_t b) { return b ? (a % b) : 0; }
                                int64_t helper_div_i64(int64_t a, int64_t b) { return b ? (a / b) : 0; }
                                int64_t helper_rem_i64(int64_t a, int64_t b) { return b ? (a % b) : 0; }
                                uint64_t helper_divu_i64(uint64_t a, uint64_t b) { return b ? (a / b) : 0; }
                                uint64_t helper_remu_i64(uint64_t a, uint64_t b) { return b ? (a % b) : 0; }
                                int64_t helper_shl_i64(int64_t a, int64_t b) { return a << (b & 63); }
                                int64_t helper_shr_i64(int64_t a, int64_t b) { return (uint64_t)a >> (b & 63); }
                                int64_t helper_sar_i64(int64_t a, int64_t b) { return a >> (b & 63); }
                                int64_t helper_mulsh_i64(int64_t a, int64_t b) { return (int64_t)(((int128_t)a * b) >> 64); }
                                int64_t helper_muluh_i64(int64_t a, int64_t b) { return (int64_t)(((uint128_t)(uint64_t)a * (uint64_t)b) >> 64); }

                                // Dummy AES tables
                                uint8_t AES_shifts[16] = {0};
                                uint8_t AES_ishifts[16] = {0};
                                uint8_t AES_sbox[256] = {0};
                                uint8_t AES_isbox[256] = {0};

                                // Memory and Clock helpers
                                void* qemu_anon_ram_alloc(size_t size, uint64_t *align) {
                                    size_t alignment = 4096;
                                    if (align) *align = alignment;
                                    void *ptr = NULL;
                                    if (posix_memalign(&ptr, alignment, size) == 0) return ptr;
                                    return NULL;
                                }
                                void qemu_anon_ram_free(void *ptr, size_t size) { free(ptr); }
                                void* qemu_memalign(size_t alignment, size_t size) {
                                    void *ptr = NULL;
                                    if (posix_memalign(&ptr, alignment, size) == 0) return ptr;
                                    return NULL;
                                }
                                void qemu_vfree(void *ptr) { free(ptr); }

                                void qemu_bitmap_set(unsigned long *map, long start, long nr) {
                                    for (long i = start; i < start + nr; i++) {
                                        map[i / (sizeof(unsigned long) * 8)] |= (1UL << (i % (sizeof(unsigned long) * 8)));
                                    }
                                }
                                void qemu_bitmap_clear(unsigned long *map, long start, long nr) {
                                    for (long i = start; i < start + nr; i++) {
                                        map[i / (sizeof(unsigned long) * 8)] &= ~(1UL << (i % (sizeof(unsigned long) * 8)));
                                    }
                                }
                                uint32_t crc32c(uint32_t crc, const uint8_t *data, size_t length) {
                                    crc = ~crc;
                                    for (size_t i = 0; i < length; i++) {
                                        crc ^= data[i];
                                        for (int j = 0; j < 8; j++) {
                                            if (crc & 1) crc = (crc >> 1) ^ 0x82F63B78;
                                            else crc = crc >> 1;
                                        }
                                    }
                                    return ~crc;
                                }
                                int64_t qemu_clock_get_ns(int type) {
                                    struct timespec ts;
                                    clock_gettime(CLOCK_MONOTONIC, &ts);
                                    return (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
                                }
                                unsigned long find_next_bit(const unsigned long *addr, unsigned long size, unsigned long offset) {
                                    for (unsigned long i = offset; i < size; i++) {
                                        if (addr[i / (sizeof(unsigned long) * 8)] & (1UL << (i % (sizeof(unsigned long) * 8)))) return i;
                                    }
                                    return size;
                                }
                                unsigned long find_next_zero_bit(const unsigned long *addr, unsigned long size, unsigned long offset) {
                                    for (unsigned long i = offset; i < size; i++) {
                                        if (!(addr[i / (sizeof(unsigned long) * 8)] & (1UL << (i % (sizeof(unsigned long) * 8))))) return i;
                                    }
                                    return size;
                                }
                            """.trimIndent()
                            
                            dummyCFile.writeText(dummyCode)
                            
                            val correctedCode = dummyCode
                                .replace("(int128_t)", "(__int128)")
                                .replace("(uint128_t)", "(unsigned __int128)")
                            dummyCFile.writeText(correctedCode)
                            
                            val proc = ProcessBuilder("gcc", "-shared", "-fPIC", "-o", dummySoFile.absolutePath, dummyCFile.absolutePath)
                                .redirectErrorStream(true)
                                .start()
                            proc.waitFor()
                            
                            if (dummySoFile.exists()) {
                                // Load the dummy library with RTLD_GLOBAL to make symbols visible to other libraries (like libunicorn_java.so)
                                val libc = com.sun.jna.NativeLibrary.getInstance("c")
                                val dlopenFunc = libc.getFunction("dlopen")
                                if (dlopenFunc != null) {
                                    // RTLD_LAZY = 1, RTLD_GLOBAL = 256 => 257
                                    val handle = dlopenFunc.invoke(com.sun.jna.Pointer::class.java, arrayOf(dummySoFile.absolutePath, 257))
                                    companionLogger.info("Successfully loaded libunicorn_dummy.so with RTLD_GLOBAL via JNA: $handle")
                                } else {
                                    // Fallback to standard loading if JNA dlopen mapping fails
                                    System.load(dummySoFile.absolutePath)
                                }
                            }
                        } catch (t: Throwable) {
                            companionLogger.warn("Failed to compile/load dummy symbols resolver library: ${t.message}")
                        }
                    }
                    
                    val stream = UniversalAndroidSandbox::class.java.getResourceAsStream(resourcePath)
                    if (stream != null) {
                        val libName = resourcePath.substringAfterLast("/")
                        val tempFile = File(tempDir, libName)
                        tempFile.outputStream().use { out -> stream.copyTo(out) }
                        System.load(tempFile.absolutePath)
                        companionLogger.info("Successfully pre-loaded native library $libName to bypass classloader extraction issue.")
                    } else {
                        companionLogger.warn("Could not find native resource $resourcePath on classpath.")
                    }
                }
            } catch (e: Throwable) {
                companionLogger.warn("Manual native library pre-loading failed (falling back to default): ${e.message}")
            }
        }
    }

    private val logger = LoggerFactory.getLogger(UniversalAndroidSandbox::class.java)

    override fun analyzeApk(
        apkFile: File,
        targetAbi: AbiType,
        emulationTimeoutMs: Long
    ): ComprehensiveAnalysisResult {
        val jniStrings = Collections.synchronizedList(mutableListOf<String>())
        val heapDumpStrings = Collections.synchronizedList(mutableListOf<String>())
        val registeredNatives = Collections.synchronizedList(mutableListOf<NativeMethodRegistration>())
        val dynamicClassLoads = Collections.synchronizedList(mutableListOf<String>())
        val behaviorLogs = Collections.synchronizedList(mutableListOf<BehaviorLog>())
        
        var sandboxStatus = SandboxStatus.COMPLETED
        var errorDetails: String? = null
        
        // 1. Run static analysis pass using LiteApkParser reflectively if available on classpath
        try {
            val parserClass = try {
                Class.forName("id.my.khuirulhuda.lib.liteapkparser.LiteApkParser")
            } catch (e: ClassNotFoundException) {
                null
            }
            
            if (parserClass != null) {
                logger.info("LiteApkParser detected on classpath. Running static analysis pass...")
                val parserInstance = parserClass.getDeclaredConstructor().newInstance()
                val analyzeMethod = parserClass.getMethod("analyzeApk", File::class.java)
                val staticResult = analyzeMethod.invoke(parserInstance, apkFile)
                
                val score = staticResult.javaClass.getMethod("getScore").invoke(staticResult) as Int
                val status = staticResult.javaClass.getMethod("getStatus").invoke(staticResult).toString()
                val dangerousPermissions = staticResult.javaClass.getMethod("getDangerousPermissions").invoke(staticResult) as List<*>
                val matchedPatterns = staticResult.javaClass.getMethod("getMatchedPatterns").invoke(staticResult) as List<*>
                val extractedEvidence = staticResult.javaClass.getMethod("getExtractedEvidence").invoke(staticResult) as List<*>
                val xorObfuscationDetected = staticResult.javaClass.getMethod("getXorObfuscationDetected").invoke(staticResult) as Boolean
                
                behaviorLogs.add(BehaviorLog(
                    category = BehaviorCategory.ANTI_ANALYSIS,
                    action = "StaticTriage",
                    target = "LiteApkParser",
                    arguments = listOf("score=$score", "status=$status"),
                    resultStatus = "COMPLETED"
                ))
                
                for (perm in dangerousPermissions) {
                    behaviorLogs.add(BehaviorLog(
                        category = BehaviorCategory.SYSTEM_PROP,
                        action = "StaticPermission",
                        target = perm.toString(),
                        arguments = emptyList(),
                        resultStatus = "DECLARED"
                    ))
                }
                
                for (pattern in matchedPatterns) {
                    behaviorLogs.add(BehaviorLog(
                        category = BehaviorCategory.ANTI_ANALYSIS,
                        action = "StaticSignature",
                        target = pattern.toString(),
                        arguments = emptyList(),
                        resultStatus = "MATCHED"
                    ))
                }
                
                for (evidence in extractedEvidence) {
                    val evidenceStr = evidence.toString()
                    jniStrings.add(evidenceStr)
                    behaviorLogs.add(BehaviorLog(
                        category = BehaviorCategory.CRYPTO,
                        action = "StaticDeobfuscate",
                        target = "evidence",
                        arguments = emptyList(),
                        resultStatus = evidenceStr
                    ))
                }
                
                if (xorObfuscationDetected) {
                    behaviorLogs.add(BehaviorLog(
                        category = BehaviorCategory.CRYPTO,
                        action = "StaticXorDetected",
                        target = "DEX",
                        arguments = emptyList(),
                        resultStatus = "TRUE"
                    ))
                }
            } else {
                logger.info("LiteApkParser not detected on classpath. Skipping static analysis pass.")
            }
        } catch (t: Throwable) {
            logger.warn("Static analysis pass failed (non-fatal): ${t.message}")
        }
        
        var emulator: AndroidEmulator? = null
        var dvm: VM? = null
        val overallStartTime = System.currentTimeMillis()
        
        try {
            val is64Bit = targetAbi == AbiType.ARM64
                val builder = if (is64Bit) {
                    AndroidEmulatorBuilder.for64Bit()
                } else {
                    AndroidEmulatorBuilder.for32Bit()
                }
                
                val emu = builder
                    .setProcessName("com.gatotkaca.unidbg.malcore.test")
                    .build()
                emulator = emu
                
                emu.memory.setLibraryResolver(AndroidResolver(23))
                
                val vm = emu.createDalvikVM(apkFile)
                vm.setVerbose(false)
                dvm = vm
                
                val customJni = SandboxJni(jniStrings, dynamicClassLoads, behaviorLogs)
                vm.setJni(customJni)
                
                val systemPropertyHook = SystemPropertyHook(emu)
                systemPropertyHook.setPropertyProvider(object : SystemPropertyProvider {
                    override fun getProperty(key: String): String? {
                        behaviorLogs.add(BehaviorLog(
                            category = BehaviorCategory.SYSTEM_PROP,
                            action = "get",
                            target = key,
                            arguments = emptyList(),
                            resultStatus = "SPOOFED"
                        ))
                        return when (key) {
                            "ro.product.model" -> "Pixel 8 Pro"
                            "ro.build.fingerprint" -> "google/shiba/shiba:14/UD1A.230805.015/10639906:user/release-keys"
                            "ro.product.brand" -> "google"
                            "ro.product.name" -> "shiba"
                            "ro.product.device" -> "shiba"
                            "ro.build.version.sdk" -> "34"
                            "ro.build.version.release" -> "14"
                            else -> null
                        }
                    }
                })
                emu.memory.addHookListener(systemPropertyHook)
                
                emu.syscallHandler.addIOResolver(object : IOResolver<AndroidFileIO> {
                    override fun resolve(emulator: Emulator<AndroidFileIO>, pathname: String, oflags: Int): FileResult<AndroidFileIO>? {
                        behaviorLogs.add(BehaviorLog(
                            category = BehaviorCategory.FILE_IO,
                            action = "open",
                            target = pathname,
                            arguments = listOf("flags=$oflags"),
                            resultStatus = "INTERCEPTED"
                        ))
                        
                        if (pathname == "/system/build.prop") {
                            val propContent = """
                                ro.product.model=Pixel 8 Pro
                                ro.build.fingerprint=google/shiba/shiba:14/UD1A.230805.015/10639906:user/release-keys
                                ro.product.brand=google
                                ro.product.name=shiba
                                ro.product.device=shiba
                                ro.build.version.sdk=34
                                ro.build.version.release=14
                            """.trimIndent().toByteArray(Charsets.UTF_8)
                            return FileResult.success(ByteArrayFileIO(oflags, pathname, propContent))
                        }
                        if (pathname == "/proc/self/maps" || pathname == "/proc/self/status") {
                            return FileResult.success(ByteArrayFileIO(oflags, pathname, ByteArray(0)))
                        }
                        return null
                    }
                })
                
                // Dobby hooks are best-effort — libdobby.so can hang or crash on some APKs.
                // Run on a timed executor: if it doesn't finish within 3s, skip hooks.
                // Dobby hooks are best-effort — libdobby.so can hang or crash on some APKs.
                // We run it synchronously on the main thread, guarded by a Unicorn BlockHook.
                val dobbyStartTime = System.currentTimeMillis()
                var dobbyTimedOut = false
                val dobbyBlockHook = object : com.github.unidbg.arm.backend.BlockHook {
                    private var unHook: com.github.unidbg.arm.backend.UnHook? = null
                    private var blockCount = 0
                    override fun onAttach(unHook: com.github.unidbg.arm.backend.UnHook) {
                        this.unHook = unHook
                    }
                    override fun detach() {
                        unHook?.unhook()
                    }
                    override fun hookBlock(backend: com.github.unidbg.arm.backend.Backend, address: Long, size: Int, userData: Any?) {
                        blockCount++
                        if (blockCount % 1000 == 0) {
                            if (System.currentTimeMillis() - dobbyStartTime > 3000) {
                                dobbyTimedOut = true
                                backend.emu_stop()
                            }
                        }
                    }
                }
                
                emu.backend.hook_add_new(dobbyBlockHook, 1L, 0L, null)
                
                val dobbyOk = try {
                    val dobby = Dobby.getInstance(emu)
                    val libc = emu.memory.findModule("libc.so")
                    if (libc != null) {
                        libc.findSymbolByName("ptrace")?.let { symbol ->
                            dobby.replace(symbol.address, object : ReplaceCallback() {
                                override fun onCall(emulator: Emulator<*>, context: HookContext, originFunction: Long): HookStatus {
                                    val request = context.getIntArg(0)
                                    if (request == 0) {
                                        behaviorLogs.add(BehaviorLog(BehaviorCategory.ANTI_ANALYSIS, "ptrace", "PTRACE_TRACEME", emptyList(), "SPOOFED_SUCCESS"))
                                        return HookStatus.RET(emulator, 0L)
                                    }
                                    return HookStatus.LR(emulator, originFunction)
                                }
                            })
                        }
                        libc.findSymbolByName("getppid")?.let { symbol ->
                            dobby.replace(symbol.address, object : ReplaceCallback() {
                                override fun onCall(emulator: Emulator<*>, context: HookContext, originFunction: Long): HookStatus {
                                    behaviorLogs.add(BehaviorLog(BehaviorCategory.ANTI_ANALYSIS, "getppid", "parent_pid", emptyList(), "SPOOFED_ZYGOTE"))
                                    return HookStatus.RET(emulator, 456L)
                                }
                            })
                        }
                        libc.findSymbolByName("socket")?.let { symbol ->
                            dobby.replace(symbol.address, object : ReplaceCallback() {
                                override fun onCall(emulator: Emulator<*>, context: HookContext, originFunction: Long): HookStatus {
                                    val domain = context.getIntArg(0); val type = context.getIntArg(1); val protocol = context.getIntArg(2)
                                    context.push(domain); context.push(type); context.push(protocol)
                                    return HookStatus.LR(emulator, originFunction)
                                }
                                override fun postCall(emulator: Emulator<*>, context: HookContext) {
                                    val protocol = context.pop() as? Int ?: 0; val type = context.pop() as? Int ?: 0; val domain = context.pop() as? Int ?: 0
                                    val fd = if (is64Bit) emulator.backend.reg_read(Arm64Const.UC_ARM64_REG_X0).toLong() else emulator.backend.reg_read(ArmConst.UC_ARM_REG_R0).toLong()
                                    behaviorLogs.add(BehaviorLog(BehaviorCategory.NETWORK, "socket", "domain=$domain", listOf("type=$type", "protocol=$protocol"), "sockfd=$fd"))
                                }
                            })
                        }
                        libc.findSymbolByName("connect")?.let { symbol ->
                            dobby.replace(symbol.address, object : ReplaceCallback() {
                                override fun onCall(emulator: Emulator<*>, context: HookContext, originFunction: Long): HookStatus {
                                    val sockfd = context.getIntArg(0); val addrPtr = context.getPointerArg(1)
                                    val family = addrPtr?.getShort(0) ?: 0
                                    val addr = if (family.toInt() == 2 && addrPtr != null) {
                                        val port = ((addrPtr.getByteArray(2, 2)[0].toInt() and 0xFF) shl 8) or (addrPtr.getByteArray(2, 2)[1].toInt() and 0xFF)
                                        val ip = addrPtr.getByteArray(4, 4).let { "${it[0].toInt() and 0xFF}.${it[1].toInt() and 0xFF}.${it[2].toInt() and 0xFF}.${it[3].toInt() and 0xFF}" }
                                        "$ip:$port"
                                    } else "family=$family"
                                    context.push(sockfd); context.push(addr)
                                    return HookStatus.LR(emulator, originFunction)
                                }
                                override fun postCall(emulator: Emulator<*>, context: HookContext) {
                                    val addr = context.pop() as? String ?: "unknown"; val sockfd = context.pop() as? Int ?: 0
                                    val ret = if (is64Bit) emulator.backend.reg_read(Arm64Const.UC_ARM64_REG_X0).toLong() else emulator.backend.reg_read(ArmConst.UC_ARM_REG_R0).toLong()
                                    behaviorLogs.add(BehaviorLog(BehaviorCategory.NETWORK, "connect", addr, listOf("sockfd=$sockfd"), "ret=$ret"))
                                }
                            })
                        }
                    }
                    true
                } catch (e: Throwable) {
                    val reason = if (dobbyTimedOut) "TimeoutException" else (e.message ?: e.javaClass.simpleName)
                    logger.warn("Dobby setup failed (non-fatal): $reason")
                    behaviorLogs.add(BehaviorLog(BehaviorCategory.ANTI_ANALYSIS, "DobbyInitFailed", "libdobby.so", emptyList(), reason))
                    false
                } finally {
                    dobbyBlockHook.detach()
                }
                logger.info("Dobby hooks active: $dobbyOk")
                
                val libsToLoad = findSharedLibrariesInApk(apkFile, targetAbi)
                
                // Strategy 1: Smart library filtering.
                // Skip known-benign, framework-heavy, or graphics-dependent libraries
                // that require Android system libs (libEGL, libandroid, libGLESv2) not
                // available in Unidbg, and only emulate small custom/suspicious libs.
                val frameworkBlacklist = listOf(
                    // Google AI / Speech / ML model engines
                    "google_speech", "google3", "elements", "soda_jni",
                    "cortex_native", "whisper", "dnnvad", "lens_", "geller",
                    // ML inference runtimes
                    "SNPE", "SnpeHtp", "tensorflow", "tflite",
                    // Voice SDK & Qualcomm/Speech Frameworks
                    "VoiceSdk", "qva", "eai", "agsa",
                    // Network / HTTP
                    "cronet",
                    // Graphics / Camera / ARCore
                    "arcore", "graphics-core", "renderscript", "framesequence",
                    "image_processing", "filterframework", "lens_vision",
                    // Standard C++ runtime
                    "c++_shared",
                    // Audio codecs (benign)
                    "ogg_opus", "opuscodec", "sbcdecoder",
                    // Placeholder / dummy stubs
                    "nptemp", "multiarch_dummy",
                    // Crash reporters
                    "nativecrashreporter", "native_crash_handler",
                    // QR / Barcode
                    "barhopper",
                    // Mapped counters
                    "mappedcounter",
                    // AndroidX and Standard Libraries
                    "androidx", "vcdiff", "gmutls"
                )
                
                // Max size threshold for auto-whitelisting large framework libs (>2MB)
                val maxSuspiciousLibSizeBytes = 2L * 1024 * 1024
                
                val (skippedLibs, targetLibs) = libsToLoad.partition { (libName, libSize) ->
                    val isBlacklisted = frameworkBlacklist.any { pattern ->
                        libName.contains(pattern, ignoreCase = true)
                    }
                    // Also skip libs that are very large unless they have a suspicious name
                    val isOversized = libSize > maxSuspiciousLibSizeBytes
                    isBlacklisted || isOversized
                }
                
                logger.info("Library Strategy: targeting ${targetLibs.size} libs, skipping ${skippedLibs.size} known-framework libs")
                skippedLibs.forEach { (name, size) ->
                    logger.info("  [SKIP] $name (${size / 1024} KB) - framework/benign")
                    behaviorLogs.add(BehaviorLog(
                        category = BehaviorCategory.ANTI_ANALYSIS,
                        action = "LoadLibrarySkipped",
                        target = name,
                        arguments = listOf("size=${size / 1024}KB"),
                        resultStatus = "FRAMEWORK_BLACKLISTED"
                    ))
                }
                targetLibs.forEach { (name, size) ->
                    logger.info("  [TARGET] $name (${size / 1024} KB) - emulating...")
                }
                
                // Per-lib timeout: each loadLibrary()+JNI_OnLoad() is run synchronously
                // on the main emulation thread. We register a Unicorn BlockHook to measure
                // elapsed time and call backend.emu_stop() if the library execution exceeds
                // the limit (e.g. 5 seconds). This avoids thread interrupts and C++ heap corruption.
                val perLibTimeoutMs = 5_000L
                for ((libName, libSize) in targetLibs) {
                    if (System.currentTimeMillis() - overallStartTime > emulationTimeoutMs) {
                        sandboxStatus = SandboxStatus.TIMEOUT
                        errorDetails = "Emulation timed out after $emulationTimeoutMs ms."
                        logger.warn(errorDetails)
                        break
                    }
                    val startTime = System.currentTimeMillis()
                    var timedOut = false
                    
                    val blockHook = object : com.github.unidbg.arm.backend.BlockHook {
                        private var unHook: com.github.unidbg.arm.backend.UnHook? = null
                        private var blockCount = 0
                        
                        override fun onAttach(unHook: com.github.unidbg.arm.backend.UnHook) {
                            this.unHook = unHook
                        }
                        override fun detach() {
                            unHook?.unhook()
                        }
                        override fun hookBlock(backend: com.github.unidbg.arm.backend.Backend, address: Long, size: Int, userData: Any?) {
                            blockCount++
                            if (blockCount % 1000 == 0) {
                                val elapsed = System.currentTimeMillis() - startTime
                                val overallElapsed = System.currentTimeMillis() - overallStartTime
                                if (elapsed > perLibTimeoutMs || overallElapsed > emulationTimeoutMs) {
                                    timedOut = true
                                    backend.emu_stop()
                                }
                            }
                        }
                    }
                    
                    emu.backend.hook_add_new(blockHook, 1L, 0L, null)
                    
                    val libResult = try {
                        val dalvikModule = vm.loadLibrary(libName, false)
                        dalvikModule.callJNI_OnLoad(emu)
                        if (timedOut) {
                            "TIMEOUT_${perLibTimeoutMs}ms"
                        } else {
                            "JNI_OnLoad_OK"
                        }
                    } catch (e: Exception) {
                        if (timedOut) {
                            "TIMEOUT_${perLibTimeoutMs}ms"
                        } else {
                            "ERROR:${e.message?.take(120) ?: e.javaClass.simpleName}"
                        }
                    } finally {
                        blockHook.detach()
                    }
                    
                    val action = when {
                        libResult.startsWith("JNI_OnLoad_OK") -> "LoadLibrary"
                        libResult.startsWith("TIMEOUT")       -> "LoadLibraryTimeout"
                        else                                  -> "LoadLibraryError"
                    }
                    logger.info("  [$action] $libName (${libSize / 1024}KB) → $libResult")
                    behaviorLogs.add(BehaviorLog(
                        category = BehaviorCategory.ANTI_ANALYSIS,
                        action = action,
                        target = libName,
                        arguments = listOf("size=${libSize / 1024}KB"),
                        resultStatus = libResult
                    ))
                }
        } catch (e: Throwable) {
            if (System.currentTimeMillis() - overallStartTime > emulationTimeoutMs) {
                sandboxStatus = SandboxStatus.TIMEOUT
                errorDetails = "Emulation timed out after $emulationTimeoutMs ms."
                logger.warn(errorDetails)
            } else {
                sandboxStatus = SandboxStatus.ENGINE_CRASH
                errorDetails = e.message ?: e.javaClass.name
                logger.error("Engine crash during emulation: ", e)
            }
        } finally {
            
            // Reflectively extract all loaded classes, JNI strings, and RegisterNatives mappings
            val currentVm = dvm
            if (currentVm != null) {
                try {
                    var currentClass: Class<*>? = currentVm.javaClass
                    var classMapField: java.lang.reflect.Field? = null
                    var globalObjectMapField: java.lang.reflect.Field? = null
                    var localObjectMapField: java.lang.reflect.Field? = null
                    
                    while (currentClass != null) {
                        if (classMapField == null) {
                            try { classMapField = currentClass.getDeclaredField("classMap") } catch (t: Throwable) {}
                        }
                        if (globalObjectMapField == null) {
                            try { globalObjectMapField = currentClass.getDeclaredField("globalObjectMap") } catch (t: Throwable) {}
                        }
                        if (localObjectMapField == null) {
                            try { localObjectMapField = currentClass.getDeclaredField("localObjectMap") } catch (t: Throwable) {}
                        }
                        currentClass = currentClass.superclass
                    }
                    
                    if (classMapField != null) {
                        classMapField.isAccessible = true
                        val classMap = classMapField.get(currentVm) as? Map<*, *>
                        if (classMap != null) {
                            for ((classNameObj, dvmClassObj) in classMap) {
                                val className = classNameObj as? String ?: continue
                                dynamicClassLoads.add(className)
                                
                                val dvmClass = dvmClassObj ?: continue
                                try {
                                    val nativesMapField = dvmClass::class.java.getDeclaredField("nativesMap")
                                    nativesMapField.isAccessible = true
                                    val nativesMap = nativesMapField.get(dvmClass) as? Map<*, *>
                                    if (nativesMap != null) {
                                        for ((methodSigObj, methodPtrObj) in nativesMap) {
                                            val methodSig = methodSigObj as? String ?: continue
                                            val methodName = methodSig.substringBefore("(")
                                            val signature = "(" + methodSig.substringAfter("(")
                                            
                                            val fnAddress = when (methodPtrObj) {
                                                is UnidbgPointer -> methodPtrObj.peer
                                                is Number -> methodPtrObj.toLong()
                                                else -> {
                                                    if (methodPtrObj != null) {
                                                        try {
                                                            val peerField = methodPtrObj.javaClass.getDeclaredField("peer")
                                                            peerField.isAccessible = true
                                                            peerField.get(methodPtrObj) as Long
                                                        } catch (t: Throwable) {
                                                            0L
                                                        }
                                                    } else 0L
                                                }
                                            }
                                            
                                            registeredNatives.add(NativeMethodRegistration(className, methodName, signature, fnAddress))
                                            behaviorLogs.add(BehaviorLog(
                                                category = BehaviorCategory.ANTI_ANALYSIS,
                                                action = "RegisterNatives",
                                                target = "$className->$methodName$signature",
                                                arguments = listOf("address=0x${fnAddress.toString(16)}"),
                                                resultStatus = "REGISTERED"
                                            ))
                                        }
                                    }
                                } catch (t: Throwable) {
                                    // Ignore field field errors
                                }
                            }
                        }
                    }
                    
                    val objectsToScan = mutableListOf<Any>()
                    if (globalObjectMapField != null) {
                        globalObjectMapField.isAccessible = true
                        val globalObjectMap = globalObjectMapField.get(currentVm) as? Map<*, *>
                        if (globalObjectMap != null) {
                            objectsToScan.addAll(globalObjectMap.values.filterNotNull())
                        }
                    }
                    if (localObjectMapField != null) {
                        localObjectMapField.isAccessible = true
                        val localObjectMap = localObjectMapField.get(currentVm) as? Map<*, *>
                        if (localObjectMap != null) {
                            objectsToScan.addAll(localObjectMap.values.filterNotNull())
                        }
                    }
                    
                    for (obj in objectsToScan) {
                        if (obj is StringObject) {
                            jniStrings.add(obj.value)
                        }
                    }
                    
                } catch (t: Throwable) {
                    logger.warn("Failed to extract VM JNI metadata reflectively: ${t.message}")
                }
            }
            
            val currentEmulator = emulator
            if (currentEmulator != null) {
                try {
                    scrapeMemory(currentEmulator, heapDumpStrings)
                } catch (e: Throwable) {
                    logger.error("Error during memory scraping: ", e)
                    if (errorDetails == null) {
                        errorDetails = "Scraper error: ${e.message}"
                    }
                } finally {
                    try {
                        currentEmulator.close()
                    } catch (e: Throwable) {
                        logger.error("Error closing emulator: ", e)
                    }
                }
            }
        }
        
        return ComprehensiveAnalysisResult(
            status = sandboxStatus,
            extractedStrings = ExtractedStrings(
                jniStrings = jniStrings.distinct(),
                heapDumpStrings = heapDumpStrings.distinct()
            ),
            jniInteractions = JniInteractions(
                registeredNatives = registeredNatives.distinct(),
                dynamicClassLoads = dynamicClassLoads.distinct()
            ),
            behaviorLogs = behaviorLogs.toList(),
            errorDetails = errorDetails
        )
    }

    // Returns list of (libName, uncompressedSizeBytes) pairs
    private fun findSharedLibrariesInApk(apkFile: File, targetAbi: AbiType): List<Pair<String, Long>> {
        val libs = mutableListOf<Pair<String, Long>>()
        val abiDir = if (targetAbi == AbiType.ARM64) "lib/arm64-v8a/" else "lib/armeabi-v7a/"
        try {
            ZipFile(apkFile).use { zip ->
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    if (entry.name.startsWith(abiDir) && entry.name.endsWith(".so")) {
                        val libFileName = entry.name.substringAfterLast("/")
                        val libName = libFileName.substringBeforeLast(".so")
                        val cleanLibName = if (libName.startsWith("lib")) libName.substring(3) else libName
                        val uncompressedSize = entry.size
                        if (libs.none { it.first == cleanLibName }) {
                            libs.add(Pair(cleanLibName, uncompressedSize))
                        }
                    }
                }
            }
        } catch (e: Exception) {
            logger.error("Failed to parse zip/apk file: ", e)
        }
        return libs
    }

    private fun scrapeMemory(emu: AndroidEmulator, results: MutableList<String>) {
        val memory = emu.memory
        val maps: Collection<MemoryMap> = memory.memoryMap
        
        for (map in maps) {
            if ((map.prot and 2) == 0) continue
            
            val label = map.toString().lowercase()
            val isStack = label.contains("stack")
            val isHeap = label.contains("malloc") || label.contains("heap")
            val isAnon = label.contains("anon")
            val isLibraryMap = label.contains(".so")
            val isSystemLibrary = label.contains("libc.so") || label.contains("libm.so") || label.contains("libdl.so")
            
            val shouldScan = (isStack || isHeap || isAnon || isLibraryMap) && !isSystemLibrary
            if (!shouldScan) continue
            
            try {
                val bytes = emu.backend.mem_read(map.base, map.size)
                if (bytes != null && bytes.isNotEmpty()) {
                    results.addAll(scanPrintableStrings(bytes, minLength = 4))
                }
            } catch (e: Throwable) {
                // Ignore read errors
            }
        }
    }

    private fun scanPrintableStrings(bytes: ByteArray, minLength: Int): List<String> {
        val list = mutableListOf<String>()
        var currentLength = 0
        var startIndex = 0
        
        for (i in bytes.indices) {
            val b = bytes[i].toInt()
            if (b in 0x20..0x7E) {
                if (currentLength == 0) {
                    startIndex = i
                }
                currentLength++
            } else {
                if (currentLength >= minLength) {
                    list.add(String(bytes, startIndex, currentLength, Charsets.US_ASCII))
                }
                currentLength = 0
            }
        }
        if (currentLength >= minLength) {
            list.add(String(bytes, startIndex, currentLength, Charsets.US_ASCII))
        }
        return list
    }
}

private data class Quadruple<A, B, C, D>(val first: A, val second: B, val third: C, val fourth: D)

class SandboxJni(
    private val jniStrings: MutableList<String>,
    private val dynamicClassLoads: MutableList<String>,
    private val behaviorLogs: MutableList<BehaviorLog>
) : AbstractJni() {

    private fun logJni(action: String, signature: String, result: String) {
        behaviorLogs.add(BehaviorLog(
            category = BehaviorCategory.ANTI_ANALYSIS,
            action = action,
            target = signature,
            arguments = emptyList(),
            resultStatus = result
        ))
    }

    private fun createDummyObject(vm: BaseVM, signature: String): DvmObject<*>? {
        val returnType = signature.substringAfterLast(")")
        return when {
            returnType == "Ljava/lang/String;" -> {
                val dummyStr = ""
                jniStrings.add(dummyStr)
                vm.resolveClass("java/lang/String").newObject(dummyStr)
            }
            returnType.endsWith(";") -> {
                val className = returnType.removePrefix("L").removeSuffix(";")
                vm.resolveClass(className).newObject(null)
            }
            else -> null
        }
    }

    override fun callObjectMethodV(
        vm: BaseVM,
        dvmObject: DvmObject<*>,
        signature: String,
        vaList: VaList
    ): DvmObject<*>? {
        logJni("callObjectMethod", signature, "INTERCEPTED")
        
        when (signature) {
            "android/content/Context->getPackageName()Ljava/lang/String;" -> {
                val pkgName = "com.gatotkaca.unidbg.malcore.test"
                jniStrings.add(pkgName)
                return vm.resolveClass("java/lang/String").newObject(pkgName)
            }
            "android/content/Context->getPackageManager()Landroid/content/pm/PackageManager;" -> {
                return vm.resolveClass("android/content/pm/PackageManager").newObject(null)
            }
            "android/content/Context->getContentResolver()Landroid/content/ContentResolver;" -> {
                return vm.resolveClass("android/content/ContentResolver").newObject(null)
            }
            "android/content/pm/PackageManager->getInstallerPackageName(Ljava/lang/String;)Ljava/lang/String;" -> {
                val installer = "com.android.vending"
                jniStrings.add(installer)
                return vm.resolveClass("java/lang/String").newObject(installer)
            }
            "android/content/pm/PackageManager->getPackageInfo(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;" -> {
                return vm.resolveClass("android/content/pm/PackageInfo").newObject(null)
            }
        }
        
        return try {
            super.callObjectMethodV(vm, dvmObject, signature, vaList)
        } catch (e: Throwable) {
            createDummyObject(vm, signature)
        }
    }

    override fun callStaticObjectMethodV(
        vm: BaseVM,
        dvmClass: DvmClass,
        signature: String,
        vaList: VaList
    ): DvmObject<*>? {
        logJni("callStaticObjectMethod", signature, "INTERCEPTED")
        
        when (signature) {
            "android/provider/Settings\$Secure->getString(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;" -> {
                val androidId = "3b4a5d6e7f8a9b0c"
                jniStrings.add(androidId)
                return vm.resolveClass("java/lang/String").newObject(androidId)
            }
        }
        
        return try {
            super.callStaticObjectMethodV(vm, dvmClass, signature, vaList)
        } catch (e: Throwable) {
            createDummyObject(vm, signature)
        }
    }

    override fun getObjectField(
        vm: BaseVM,
        dvmObject: DvmObject<*>,
        signature: String
    ): DvmObject<*>? {
        logJni("getObjectField", signature, "INTERCEPTED")
        
        if (signature == "android/content/pm/PackageInfo->signatures:[Landroid/content/pm/Signature;") {
            val signatureClass = vm.resolveClass("android/content/pm/Signature")
            val mockSig = signatureClass.newObject("30820268308201d1a003020102020900e57b77...")
            return ArrayObject(mockSig)
        }
        
        return try {
            super.getObjectField(vm, dvmObject, signature)
        } catch (e: Throwable) {
            createDummyObject(vm, signature)
        }
    }

    override fun callVoidMethodV(vm: BaseVM, dvmObject: DvmObject<*>, signature: String, vaList: VaList) {
        logJni("callVoidMethod", signature, "INTERCEPTED")
        try {
            super.callVoidMethodV(vm, dvmObject, signature, vaList)
        } catch (e: Throwable) {
            // Suppress fallback error
        }
    }

    override fun callStaticVoidMethodV(vm: BaseVM, dvmClass: DvmClass, signature: String, vaList: VaList) {
        logJni("callStaticVoidMethod", signature, "INTERCEPTED")
        try {
            super.callStaticVoidMethodV(vm, dvmClass, signature, vaList)
        } catch (e: Throwable) {
            // Suppress fallback error
        }
    }

    override fun callBooleanMethodV(vm: BaseVM, dvmObject: DvmObject<*>, signature: String, vaList: VaList): Boolean {
        logJni("callBooleanMethod", signature, "INTERCEPTED")
        return try {
            super.callBooleanMethodV(vm, dvmObject, signature, vaList)
        } catch (e: Throwable) {
            false
        }
    }

    override fun callStaticBooleanMethodV(vm: BaseVM, dvmClass: DvmClass, signature: String, vaList: VaList): Boolean {
        logJni("callStaticBooleanMethod", signature, "INTERCEPTED")
        return try {
            super.callStaticBooleanMethodV(vm, dvmClass, signature, vaList)
        } catch (e: Throwable) {
            false
        }
    }

    override fun callIntMethodV(vm: BaseVM, dvmObject: DvmObject<*>, signature: String, vaList: VaList): Int {
        logJni("callIntMethod", signature, "INTERCEPTED")
        return try {
            super.callIntMethodV(vm, dvmObject, signature, vaList)
        } catch (e: Throwable) {
            0
        }
    }

    override fun callStaticIntMethodV(vm: BaseVM, dvmClass: DvmClass, signature: String, vaList: VaList): Int {
        logJni("callStaticIntMethod", signature, "INTERCEPTED")
        return try {
            super.callStaticIntMethodV(vm, dvmClass, signature, vaList)
        } catch (e: Throwable) {
            0
        }
    }
}
