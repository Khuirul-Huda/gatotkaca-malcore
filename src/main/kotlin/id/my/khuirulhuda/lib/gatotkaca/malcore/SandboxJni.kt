package id.my.khuirulhuda.lib.gatotkaca.malcore

import com.github.unidbg.linux.android.dvm.AbstractJni
import com.github.unidbg.linux.android.dvm.BaseVM
import com.github.unidbg.linux.android.dvm.DvmClass
import com.github.unidbg.linux.android.dvm.DvmObject
import com.github.unidbg.linux.android.dvm.VaList
import com.github.unidbg.linux.android.dvm.array.ArrayObject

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
