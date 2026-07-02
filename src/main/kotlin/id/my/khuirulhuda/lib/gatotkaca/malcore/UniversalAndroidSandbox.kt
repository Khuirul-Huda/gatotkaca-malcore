package id.my.khuirulhuda.lib.gatotkaca.malcore

import com.github.unidbg.AndroidEmulator
import com.github.unidbg.linux.android.AndroidEmulatorBuilder
import com.github.unidbg.linux.android.AndroidResolver
import com.github.unidbg.linux.android.dvm.VM
import com.github.unidbg.linux.android.dvm.StringObject
import com.github.unidbg.memory.MemoryMap
import com.github.unidbg.pointer.UnidbgPointer
import org.slf4j.LoggerFactory
import java.io.File
import java.util.Collections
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
                    
                    if (osName.contains("linux")) {
                        try {
                            val dummyCFile = File(tempDir, "libunicorn_dummy.c")
                            val dummySoFile = File(tempDir, "libunicorn_dummy.so")
                            
                            val dummyCode = """
                                #define _GNU_SOURCE
                                #include <stdint.h>
                                #include <stdlib.h>
                                #include <time.h>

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

                                uint8_t AES_shifts[16] = {0};
                                uint8_t AES_ishifts[16] = {0};
                                uint8_t AES_sbox[256] = {0};
                                uint8_t AES_isbox[256] = {0};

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
                                val libc = com.sun.jna.NativeLibrary.getInstance("c")
                                val dlopenFunc = libc.getFunction("dlopen")
                                if (dlopenFunc != null) {
                                    val handle = dlopenFunc.invoke(com.sun.jna.Pointer::class.java, arrayOf(dummySoFile.absolutePath, 257))
                                    companionLogger.info("Successfully loaded libunicorn_dummy.so with RTLD_GLOBAL via JNA: $handle")
                                } else {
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
        
        // 1. Run static analysis pass using LiteApkParser (if available on classpath)
        LiteApkParserBridge(apkFile, behaviorLogs, jniStrings).run()
        
        // 2. Extract and parse DEX strings to map API capabilities
        DexStringParser(apkFile, behaviorLogs, jniStrings).run()
        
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
            
            // Set up modular hooks setup using single responsibility layer classes
            SystemPropertyHookLayer(emu, behaviorLogs).setup()
            FileHookLayer(emu, behaviorLogs).setup()
            DobbyHookLayer(emu, is64Bit, behaviorLogs).setup()
            
            val libsToLoad = findSharedLibrariesInApk(apkFile, targetAbi)
            
            val frameworkBlacklist = listOf(
                "google_speech", "google3", "elements", "soda_jni",
                "cortex_native", "whisper", "dnnvad", "lens_", "geller",
                "SNPE", "SnpeHtp", "tensorflow", "tflite",
                "VoiceSdk", "qva", "eai", "agsa",
                "cronet",
                "arcore", "graphics-core", "renderscript", "framesequence",
                "image_processing", "filterframework", "lens_vision",
                "c++_shared",
                "ogg_opus", "opuscodec", "sbcdecoder",
                "nptemp", "multiarch_dummy",
                "nativecrashreporter", "native_crash_handler",
                "barhopper",
                "mappedcounter",
                "androidx", "vcdiff", "gmutls"
            )
            
            val maxSuspiciousLibSizeBytes = 2L * 1024 * 1024
            
            val (skippedLibs, targetLibs) = libsToLoad.partition { (libName, libSize) ->
                val isBlacklisted = frameworkBlacklist.any { pattern ->
                    libName.contains(pattern, ignoreCase = true)
                }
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
                                    // Ignore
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
