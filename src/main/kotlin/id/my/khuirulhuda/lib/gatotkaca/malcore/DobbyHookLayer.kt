package id.my.khuirulhuda.lib.gatotkaca.malcore

import com.github.unidbg.AndroidEmulator
import com.github.unidbg.Emulator
import com.github.unidbg.hook.HookContext
import com.github.unidbg.hook.ReplaceCallback
import com.github.unidbg.hook.hookzz.Dobby
import com.github.unidbg.pointer.UnidbgPointer
import org.slf4j.LoggerFactory
import unicorn.Arm64Const
import unicorn.ArmConst

class DobbyHookLayer(
    private val emu: AndroidEmulator,
    private val is64Bit: Boolean,
    private val behaviorLogs: MutableList<BehaviorLog>
) {
    private val logger = LoggerFactory.getLogger(DobbyHookLayer::class.java)

    fun setup() {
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
                        override fun onCall(emulator: Emulator<*>, context: HookContext, originFunction: Long): com.github.unidbg.arm.HookStatus {
                            val request = context.getIntArg(0)
                            if (request == 0) {
                                behaviorLogs.add(BehaviorLog(BehaviorCategory.ANTI_ANALYSIS, "ptrace", "PTRACE_TRACEME", emptyList(), "SPOOFED_SUCCESS"))
                                return com.github.unidbg.arm.HookStatus.RET(emulator, 0L)
                            }
                            return com.github.unidbg.arm.HookStatus.LR(emulator, originFunction)
                        }
                    })
                }
                libc.findSymbolByName("getppid")?.let { symbol ->
                    dobby.replace(symbol.address, object : ReplaceCallback() {
                        override fun onCall(emulator: Emulator<*>, context: HookContext, originFunction: Long): com.github.unidbg.arm.HookStatus {
                            behaviorLogs.add(BehaviorLog(BehaviorCategory.ANTI_ANALYSIS, "getppid", "parent_pid", emptyList(), "SPOOFED_ZYGOTE"))
                            return com.github.unidbg.arm.HookStatus.RET(emulator, 456L)
                        }
                    })
                }
                libc.findSymbolByName("socket")?.let { symbol ->
                    dobby.replace(symbol.address, object : ReplaceCallback() {
                        override fun onCall(emulator: Emulator<*>, context: HookContext, originFunction: Long): com.github.unidbg.arm.HookStatus {
                            val domain = context.getIntArg(0); val type = context.getIntArg(1); val protocol = context.getIntArg(2)
                            context.push(domain); context.push(type); context.push(protocol)
                            return com.github.unidbg.arm.HookStatus.LR(emulator, originFunction)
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
                        override fun onCall(emulator: Emulator<*>, context: HookContext, originFunction: Long): com.github.unidbg.arm.HookStatus {
                            val sockfd = context.getIntArg(0); val addrPtr = context.getPointerArg(1)
                            val family = addrPtr?.getShort(0) ?: 0
                            val addr = if (family.toInt() == 2 && addrPtr != null) {
                                val port = ((addrPtr.getByteArray(2, 2)[0].toInt() and 0xFF) shl 8) or (addrPtr.getByteArray(2, 2)[1].toInt() and 0xFF)
                                val ip = addrPtr.getByteArray(4, 4).let { "${it[0].toInt() and 0xFF}.${it[1].toInt() and 0xFF}.${it[2].toInt() and 0xFF}.${it[3].toInt() and 0xFF}" }
                                "$ip:$port"
                            } else "family=$family"
                            context.push(sockfd); context.push(addr)
                            return com.github.unidbg.arm.HookStatus.LR(emulator, originFunction)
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
    }
}
