package id.my.khuirulhuda.lib.gatotkaca.malcore

import org.slf4j.LoggerFactory
import java.io.File

class LiteApkParserBridge(
    private val apkFile: File,
    private val behaviorLogs: MutableList<BehaviorLog>,
    private val jniStrings: MutableList<String>
) {
    private val logger = LoggerFactory.getLogger(LiteApkParserBridge::class.java)

    fun run() {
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
    }
}
