package id.my.khuirulhuda.lib.gatotkaca.malcore

import com.github.unidbg.AndroidEmulator
import com.github.unidbg.Emulator
import com.github.unidbg.file.FileResult
import com.github.unidbg.file.IOResolver
import com.github.unidbg.file.linux.AndroidFileIO
import com.github.unidbg.linux.file.ByteArrayFileIO

class FileHookLayer(
    private val emu: AndroidEmulator,
    private val behaviorLogs: MutableList<BehaviorLog>
) {
    fun setup() {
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
    }
}
