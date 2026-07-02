package id.my.khuirulhuda.lib.gatotkaca.malcore

import java.io.File
import kotlin.test.Test
import kotlin.test.assertNotNull

class SandboxTest {
    @Test
    fun testSandboxCompilationAndMockRun() {
        val sandbox = UniversalAndroidSandbox()
        
        // Scan for sample apks in liteapkparser/sample
        val sampleDir = File("../liteapkparser/sample")
        val apkFiles = if (sampleDir.exists() && sampleDir.isDirectory) {
            sampleDir.listFiles { _, name -> name.endsWith(".apk") }?.toList() ?: emptyList()
        } else {
            emptyList()
        }
        
        if (apkFiles.isNotEmpty()) {
            println("Found ${apkFiles.size} sample APKs to analyze.")
            for (file in apkFiles) {
                println("\n==================================================")
                println("Analyzing APK: ${file.name} (${file.length() / 1024 / 1024} MB)")
                println("==================================================")
                
                // 30s for large APKs — smart filter ensures only suspicious small libs are emulated
                val timeoutMs = if (file.length() > 10_000_000L) 30_000L else 10_000L
                val result = sandbox.analyzeApk(file, targetAbi = AbiType.ARM64, emulationTimeoutMs = timeoutMs)
                
                println("\n=== Analysis Result for ${file.name} ===")
                println("Sandbox Status: ${result.status}")
                println("Extracted Strings (JNI Env - count: ${result.extractedStrings.jniStrings.size}):")
                result.extractedStrings.jniStrings.take(30).forEach { println("  - $it") }
                if (result.extractedStrings.jniStrings.size > 30) {
                    println("  ... and ${result.extractedStrings.jniStrings.size - 30} more")
                }
                
                println("Extracted Strings (Heap Dump - count: ${result.extractedStrings.heapDumpStrings.size}):")
                result.extractedStrings.heapDumpStrings.take(30).forEach { println("  - $it") }
                if (result.extractedStrings.heapDumpStrings.size > 30) {
                    println("  ... and ${result.extractedStrings.heapDumpStrings.size - 30} more")
                }
                
                println("JNI Interactions:")
                println("  Registered Natives: ${result.jniInteractions.registeredNatives.size}")
                result.jniInteractions.registeredNatives.forEach { native ->
                    println("    * ${native.className} -> ${native.methodName}${native.signature} @ 0x${native.functionAddress.toString(16)}")
                }
                println("  Dynamic Class Loads: ${result.jniInteractions.dynamicClassLoads}")
                
                println("Behavior Logs (count: ${result.behaviorLogs.size}):")
                result.behaviorLogs.take(50).forEach { log ->
                    println("  [${log.category}] Action: ${log.action}, Target: ${log.target}, Args: ${log.arguments}, Result: ${log.resultStatus}")
                }
                if (result.behaviorLogs.size > 50) {
                    println("  ... and ${result.behaviorLogs.size - 50} more logs")
                }
                
                println("Error Details: ${result.errorDetails}")
            }
        } else {
            println("No sample APKs found, running mock file test.")
            val mockFile = File("mock-nonexistent-apk.apk")
            val result = sandbox.analyzeApk(mockFile, targetAbi = AbiType.ARM64, emulationTimeoutMs = 2000)
            println("Sandbox Status: ${result.status}")
            assertNotNull(result)
        }
    }
}
