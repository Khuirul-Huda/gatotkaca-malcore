package id.my.khuirulhuda.lib.gatotkaca.malcore

import java.io.File

interface UniversalApkSandbox {
    fun analyzeApk(
        apkFile: File,
        targetAbi: AbiType = AbiType.ARM64,
        emulationTimeoutMs: Long = 15000
    ): ComprehensiveAnalysisResult
}

enum class AbiType { ARM, ARM64 }

data class ComprehensiveAnalysisResult(
    val status: SandboxStatus,
    val extractedStrings: ExtractedStrings,
    val jniInteractions: JniInteractions,
    val behaviorLogs: List<BehaviorLog>,
    val errorDetails: String? = null
)

enum class SandboxStatus { COMPLETED, TIMEOUT, ENGINE_CRASH }

data class ExtractedStrings(
    val jniStrings: List<String>,       // Strings intercepted from JNI Env boundary
    val heapDumpStrings: List<String>   // Raw ASCII/UTF-8 strings extracted from strategic dynamic memory maps post-execution
)

data class JniInteractions(
    val registeredNatives: List<NativeMethodRegistration>,
    val dynamicClassLoads: List<String>
)

data class NativeMethodRegistration(
    val className: String,
    val methodName: String,
    val signature: String,
    val functionAddress: Long
)

data class BehaviorLog(
    val category: BehaviorCategory,
    val action: String,
    val target: String,
    val arguments: List<String>,
    val resultStatus: String
)

enum class BehaviorCategory { FILE_IO, NETWORK, ANTI_ANALYSIS, SYSTEM_PROP, CRYPTO }
