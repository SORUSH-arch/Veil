package dev.veil.android.platform

import android.content.ComponentName
import android.content.ServiceConnection
import android.os.IBinder
import dev.veil.android.BuildConfig
import dev.veil.android.IShellService
import dev.veil.android.core.PrivilegeTier
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import rikka.shizuku.Shizuku
import java.io.BufferedReader
import java.io.InputStreamReader
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

data class ShellResult(
    val exitCode: Int,
    val stdout: String,
    val stderr: String
) {
    val isSuccess: Boolean get() = exitCode == 0
}

/**
 * Runs inside Shizuku's privileged user service process (UID 2000 shell or UID 0 root).
 */
class ShizukuShellUserService : IShellService.Stub() {
    override fun destroy() {
        System.exit(0)
    }

    override fun execCommand(command: String?): String {
        if (command.isNullOrBlank()) return "EXIT:1\nEmpty command"
        return try {
            val proc = ProcessBuilder("sh", "-c", command)
                .redirectErrorStream(true)
                .start()
            val out = proc.inputStream.bufferedReader().readText()
            val finished = proc.waitFor(15, TimeUnit.SECONDS)
            if (!finished) {
                proc.destroyForcibly()
                "EXIT:124\nCommand timed out"
            } else {
                "EXIT:${proc.exitValue()}\n$out"
            }
        } catch (exc: Throwable) {
            "EXIT:1\n${exc.message ?: exc.javaClass.simpleName}"
        }
    }

    override fun getUid(): Int = android.os.Process.myUid()
}

/**
 * Unified privilege detector & command runner supporting Standard, Shizuku, and Root (su).
 */
class PrivilegeController {
    private val shizukuServiceRef = AtomicReference<IShellService?>(null)
    private var boundShizuku = false

    private val shizukuConnection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            if (service != null && service.pingBinder()) {
                shizukuServiceRef.set(IShellService.Stub.asInterface(service))
            }
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            shizukuServiceRef.set(null)
        }
    }

    private val userServiceArgs: Shizuku.UserServiceArgs by lazy {
        Shizuku.UserServiceArgs(
            ComponentName(BuildConfig.APPLICATION_ID, ShizukuShellUserService::class.java.name)
        )
            .daemon(false)
            .processNameSuffix("veil_shell")
            .debuggable(BuildConfig.DEBUG)
            .version(BuildConfig.VERSION_CODE)
    }

    fun isShizukuAvailable(): Boolean = runCatching { Shizuku.pingBinder() }.getOrDefault(false)

    fun isShizukuPermissionGranted(): Boolean = runCatching {
        Shizuku.pingBinder() &&
            !Shizuku.isPreV11() &&
            Shizuku.checkSelfPermission() == android.content.pm.PackageManager.PERMISSION_GRANTED
    }.getOrDefault(false)

    fun requestShizukuPermission(requestCode: Int = 9001): Boolean {
        return runCatching {
            if (Shizuku.pingBinder() && !Shizuku.isPreV11()) {
                Shizuku.requestPermission(requestCode)
                true
            } else {
                false
            }
        }.getOrDefault(false)
    }

    fun bindShizukuServiceIfReady() {
        if (!isShizukuPermissionGranted()) return
        if (shizukuServiceRef.get() != null) return
        runCatching {
            Shizuku.bindUserService(userServiceArgs, shizukuConnection)
            boundShizuku = true
        }
    }

    fun unbindShizukuService() {
        if (boundShizuku) {
            runCatching { Shizuku.unbindUserService(userServiceArgs, shizukuConnection, true) }
            boundShizuku = false
            shizukuServiceRef.set(null)
        }
    }

    suspend fun detectPrivilegeTier(): PrivilegeTier = withContext(Dispatchers.IO) {
        if (probeRootAccess()) {
            return@withContext PrivilegeTier.ROOT
        }
        if (isShizukuPermissionGranted()) {
            bindShizukuServiceIfReady()
            val uid = runCatching { shizukuServiceRef.get()?.uid }.getOrNull()
            return@withContext if (uid == 0) PrivilegeTier.ROOT else PrivilegeTier.SHIZUKU
        }
        PrivilegeTier.STANDARD
    }

    fun probeRootAccess(): Boolean {
        val result = execSu("id -u")
        return result.isSuccess && result.stdout.trim() == "0"
    }

    suspend fun execPrivileged(command: String, preferredTier: PrivilegeTier): ShellResult =
        withContext(Dispatchers.IO) {
            when (preferredTier) {
                PrivilegeTier.ROOT -> {
                    val shizukuSvc = shizukuServiceRef.get()
                    if (shizukuSvc != null && runCatching { shizukuSvc.uid == 0 }.getOrDefault(false)) {
                        execViaShizuku(shizukuSvc, command)
                    } else {
                        execSu(command)
                    }
                }
                PrivilegeTier.SHIZUKU -> {
                    bindShizukuServiceIfReady()
                    val svc = shizukuServiceRef.get()
                    if (svc != null) {
                        execViaShizuku(svc, command)
                    } else {
                        ShellResult(1, "", "Shizuku service is binding — retry in a moment.")
                    }
                }
                PrivilegeTier.STANDARD -> {
                    ShellResult(1, "", "Privileged execution requires Shizuku or Root access.")
                }
            }
        }

    private fun execViaShizuku(svc: IShellService, command: String): ShellResult {
        return try {
            val raw = svc.execCommand(command)
            val firstLine = raw.substringBefore('\n')
            val code = firstLine.removePrefix("EXIT:").trim().toIntOrNull() ?: 1
            val body = if (raw.contains('\n')) raw.substringAfter('\n') else ""
            ShellResult(code, body, if (code == 0) "" else body)
        } catch (exc: Throwable) {
            ShellResult(1, "", exc.message ?: "Shizuku IPC failed")
        }
    }

    private fun execSu(command: String): ShellResult {
        return try {
            val proc = ProcessBuilder("su", "-c", command).start()
            val stdout = BufferedReader(InputStreamReader(proc.inputStream)).readText()
            val stderr = BufferedReader(InputStreamReader(proc.errorStream)).readText()
            val ok = proc.waitFor(12, TimeUnit.SECONDS)
            if (!ok) {
                proc.destroyForcibly()
                ShellResult(124, stdout, "su command timed out")
            } else {
                ShellResult(proc.exitValue(), stdout, stderr)
            }
        } catch (exc: Throwable) {
            ShellResult(1, "", exc.message ?: "su binary unavailable")
        }
    }
}
