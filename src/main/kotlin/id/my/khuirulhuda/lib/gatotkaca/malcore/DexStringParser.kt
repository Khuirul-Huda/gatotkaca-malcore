package id.my.khuirulhuda.lib.gatotkaca.malcore

import org.slf4j.LoggerFactory
import java.io.File
import java.util.zip.ZipFile

class DexStringParser(
    private val apkFile: File,
    private val behaviorLogs: MutableList<BehaviorLog>,
    private val jniStrings: MutableList<String>
) {
    private val logger = LoggerFactory.getLogger(DexStringParser::class.java)

    fun run() {
        try {
            ZipFile(apkFile).use { zip ->
                val dexEntries = zip.entries().asSequence().filter { it.name.startsWith("classes") && it.name.endsWith(".dex") }
                for (entry in dexEntries) {
                    val dexBytes = zip.getInputStream(entry).readBytes()
                    val dexStrings = parseDexStrings(dexBytes)
                    
                    val sensitiveAPIMap = mapOf(
                        "android/telephony/SmsManager" to Pair(BehaviorCategory.SYSTEM_PROP, "SmsSending"),
                        "sendTextMessage" to Pair(BehaviorCategory.SYSTEM_PROP, "SmsSending"),
                        "SMS_RECEIVED" to Pair(BehaviorCategory.ANTI_ANALYSIS, "SmsInterceptReceiver"),
                        "android/telephony/TelephonyManager" to Pair(BehaviorCategory.SYSTEM_PROP, "DeviceIdentifiers"),
                        "getDeviceId" to Pair(BehaviorCategory.SYSTEM_PROP, "DeviceIdentifiers"),
                        "getSubscriberId" to Pair(BehaviorCategory.SYSTEM_PROP, "DeviceIdentifiers"),
                        "getLine1Number" to Pair(BehaviorCategory.SYSTEM_PROP, "DeviceIdentifiers"),
                        "java/lang/Runtime" to Pair(BehaviorCategory.ANTI_ANALYSIS, "ShellExecution"),
                        "exec" to Pair(BehaviorCategory.ANTI_ANALYSIS, "ShellExecution"),
                        "su" to Pair(BehaviorCategory.ANTI_ANALYSIS, "RootCheckOrShell"),
                        "android/app/admin/DevicePolicyManager" to Pair(BehaviorCategory.ANTI_ANALYSIS, "DeviceAdmin"),
                        "android/accessibilityservice/AccessibilityService" to Pair(BehaviorCategory.ANTI_ANALYSIS, "AccessibilityService"),
                        "java/net/HttpURLConnection" to Pair(BehaviorCategory.NETWORK, "HttpNetworking"),
                        "okhttp3/" to Pair(BehaviorCategory.NETWORK, "HttpNetworking"),
                        "HttpClient" to Pair(BehaviorCategory.NETWORK, "HttpNetworking"),
                        "javax/crypto/Cipher" to Pair(BehaviorCategory.CRYPTO, "Cryptography"),
                        "dalvik/system/DexClassLoader" to Pair(BehaviorCategory.ANTI_ANALYSIS, "DynamicClassLoading"),
                        "dalvik/system/PathClassLoader" to Pair(BehaviorCategory.ANTI_ANALYSIS, "DynamicClassLoading")
                    )
                    
                    val matchedAPIs = mutableSetOf<String>()
                    for (str in dexStrings) {
                        for ((pattern, categoryPair) in sensitiveAPIMap) {
                            if (str.contains(pattern) && !matchedAPIs.contains(pattern)) {
                                matchedAPIs.add(pattern)
                                behaviorLogs.add(BehaviorLog(
                                    category = categoryPair.first,
                                    action = "ReferencedAPI",
                                    target = str.take(120),
                                    arguments = listOf("pattern=$pattern", "dex=${entry.name}"),
                                    resultStatus = "DETECTED"
                                ))
                            }
                        }
                    }
                }
            }
        } catch (t: Throwable) {
            logger.warn("DEX capability parsing failed: ${t.message}")
        }
    }

    private fun parseDexStrings(dexBytes: ByteArray): List<String> {
        val strings = mutableListOf<String>()
        if (dexBytes.size < 64) return strings
        
        fun readInt(offset: Int): Int {
            return (dexBytes[offset].toInt() and 0xFF) or
                   ((dexBytes[offset + 1].toInt() and 0xFF) shl 8) or
                   ((dexBytes[offset + 2].toInt() and 0xFF) shl 16) or
                   ((dexBytes[offset + 3].toInt() and 0xFF) shl 24)
        }
        
        val stringIdsSize = readInt(56)
        val stringIdsOff = readInt(60)
        
        if (stringIdsSize <= 0 || stringIdsOff < 64 || stringIdsOff >= dexBytes.size) {
            return strings
        }
        
        for (i in 0 until stringIdsSize) {
            val offPtr = stringIdsOff + i * 4
            if (offPtr + 4 > dexBytes.size) break
            val strOff = readInt(offPtr)
            if (strOff < 0 || strOff >= dexBytes.size) continue
            
            var idx = strOff
            var size = 0
            var shift = 0
            while (idx < dexBytes.size) {
                val b = dexBytes[idx].toInt()
                idx++
                size = size or ((b and 0x7F) shl shift)
                if ((b and 0x80) == 0) {
                    break
                }
                shift += 7
            }
            
            if (size > 0 && idx + size <= dexBytes.size) {
                try {
                    val str = String(dexBytes, idx, size, Charsets.UTF_8)
                    strings.add(str)
                } catch (t: Throwable) {}
            }
        }
        return strings
    }
}
