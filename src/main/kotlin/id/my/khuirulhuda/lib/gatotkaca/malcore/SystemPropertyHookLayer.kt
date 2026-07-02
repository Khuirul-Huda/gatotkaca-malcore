package id.my.khuirulhuda.lib.gatotkaca.malcore

import com.github.unidbg.AndroidEmulator
import com.github.unidbg.linux.android.SystemPropertyHook
import com.github.unidbg.linux.android.SystemPropertyProvider

class SystemPropertyHookLayer(
    private val emu: AndroidEmulator,
    private val behaviorLogs: MutableList<BehaviorLog>
) {
    fun setup() {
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
    }
}
