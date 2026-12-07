package com.example.fod.root

import android.content.Context
import android.media.MediaScannerConnection
import android.os.Environment
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.concurrent.TimeUnit

data class CommandResult(
    val exitCode: Int,
    val stdout: String,
    val stderr: String,
    val durationMs: Long,
    val timedOut: Boolean = false,
) {
    val isSuccess: Boolean get() = exitCode == 0 && !timedOut
}

data class RootCheckResult(
    val granted: Boolean,
    val idOutput: String,
    val suPath: String?,
)

interface LiveCaptureHandle {
    suspend fun stopAndCollect(): LiveCaptureRawOutput
}

data class LiveCaptureRawOutput(
    val logcatRaw: String,
    val geteventRaw: String,
    val dmesgPostRaw: String,
    val captureDurationMs: Long,
)

interface CommandRunner {
    suspend fun checkRootAccess(): RootCheckResult
    suspend fun execRoot(command: String, timeoutMs: Long = 10_000L): CommandResult
    suspend fun execShell(command: String, timeoutMs: Long = 8_000L): CommandResult
    suspend fun readFileBytesRoot(path: String, maxBytes: Int = 4 * 1024 * 1024): ByteArray?
    suspend fun startLiveCapture(captureDir: File): LiveCaptureHandle?
    suspend fun exportJsonToSdcard(fileName: String, content: String): ExportFileResult
}

data class ExportFileResult(
    val success: Boolean,
    val targetPath: String,
    val usedRoot: Boolean,
    val error: String?,
)

class SuCommandRunner(
    private val context: Context,
) : CommandRunner {

    private val forbiddenMutations = listOf(
        "setenforce",
        "mount -o rw",
        "mount -o remount",
        "setprop ",
        "fastboot",
        "reboot",
        "rm -rf /system",
        "rm -rf /vendor",
        "rm -rf /boot",
        "dd if=",
    )

    private fun validateReadOnlyCommand(command: String) {
        val lower = command.lowercase()
        for (pattern in forbiddenMutations) {
            require(!lower.contains(pattern)) {
                "Commande interdite en mode lecture seule : $pattern"
            }
        }
    }

    override suspend fun checkRootAccess(): RootCheckResult = withContext(Dispatchers.IO) {
        val knownSuPaths = listOf(
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/debug_ramdisk/su",
            "/data/adb/ksu/bin/su",
            "/data/adb/ap/bin/su",
        )
        val whichResult = execShell("which su 2>/dev/null", timeoutMs = 3_000L)
        val detectedPath = whichResult.stdout.trim().takeIf { it.isNotBlank() }
            ?: knownSuPaths.firstOrNull { File(it).exists() }

        val idRes = execRaw(
            binary = "su",
            args = listOf("-c", "id"),
            timeoutMs = 6_000L,
        )
        val out = idRes.stdout.trim()
        val granted = idRes.isSuccess && out.contains("uid=0")
        RootCheckResult(
            granted = granted,
            idOutput = out.ifBlank { idRes.stderr.trim().ifBlank { "root_unavailable" } },
            suPath = detectedPath,
        )
    }

    override suspend fun execRoot(command: String, timeoutMs: Long): CommandResult =
        withContext(Dispatchers.IO) {
            validateReadOnlyCommand(command)
            execRaw(binary = "su", args = listOf("-c", command), timeoutMs = timeoutMs)
        }

    override suspend fun execShell(command: String, timeoutMs: Long): CommandResult =
        withContext(Dispatchers.IO) {
            validateReadOnlyCommand(command)
            execRaw(binary = "sh", args = listOf("-c", command), timeoutMs = timeoutMs)
        }

    override suspend fun readFileBytesRoot(path: String, maxBytes: Int): ByteArray? =
        withContext(Dispatchers.IO) {
            val safePath = shellQuote(path)
            val startNs = System.nanoTime()
            var process: Process? = null
            try {
                process = ProcessBuilder("su", "-c", "cat $safePath")
                    .redirectErrorStream(false)
                    .start()
                val outStream = ByteArrayOutputStream()
                val buf = ByteArray(16 * 1024)
                val input = process.inputStream
                var total = 0
                while (total < maxBytes) {
                    val read = input.read(buf, 0, minOf(buf.size, maxBytes - total))
                    if (read <= 0) break
                    outStream.write(buf, 0, read)
                    total += read
                }
                val finished = process.waitFor(5_000L, TimeUnit.MILLISECONDS)
                if (!finished) {
                    process.destroyForcibly()
                    return@withContext null
                }
                if (process.exitValue() != 0 && total == 0) {
                    return@withContext null
                }
                outStream.toByteArray()
            } catch (_: Throwable) {
                null
            } finally {
                process?.destroy()
                @Suppress("UNUSED_VARIABLE")
                val elapsed = (System.nanoTime() - startNs) / 1_000_000L
            }
        }

    override suspend fun startLiveCapture(captureDir: File): LiveCaptureHandle? =
        withContext(Dispatchers.IO) {
            try {
                captureDir.mkdirs()
                val logcatFile = File(captureDir, "live_logcat.txt")
                val geteventFile = File(captureDir, "live_getevent.txt")
                val pidFile = File(captureDir, "live_pids.txt")
                logcatFile.writeText("")
                geteventFile.writeText("")
                pidFile.writeText("")

                val logcatPath = shellQuote(logcatFile.absolutePath)
                val geteventPath = shellQuote(geteventFile.absolutePath)
                val pidPath = shellQuote(pidFile.absolutePath)

                // Launch passive read-only background streams under su, recording child PIDs.
                val startCmd = """
                    rm -f $pidPath
                    (logcat -v epoch -b main,system,events,kernel,crash -T 1 > $logcatPath 2>&1) &
                    echo $! >> $pidPath
                    (getevent -lt > $geteventPath 2>&1) &
                    echo $! >> $pidPath
                """.trimIndent()

                val startRes = execRaw("su", listOf("-c", startCmd), timeoutMs = 4_000L)
                if (!startRes.isSuccess) {
                    return@withContext null
                }
                val startMs = System.currentTimeMillis()

                object : LiveCaptureHandle {
                    override suspend fun stopAndCollect(): LiveCaptureRawOutput =
                        withContext(Dispatchers.IO) {
                            val stopCmd = """
                                if [ -f $pidPath ]; then
                                  for p in $(cat $pidPath); do
                                    kill -TERM "${'$'}p" 2>/dev/null || true
                                  done
                                  sleep 0.2
                                  for p in $(cat $pidPath); do
                                    kill -KILL "${'$'}p" 2>/dev/null || true
                                  done
                                fi
                            """.trimIndent()
                            execRaw("su", listOf("-c", stopCmd), timeoutMs = 4_000L)
                            val dmesgPost = execRaw(
                                "su",
                                listOf("-c", "dmesg -T 2>/dev/null || dmesg"),
                                timeoutMs = 6_000L,
                            ).stdout
                            val endMs = System.currentTimeMillis()
                            val logText = runCatching {
                                if (logcatFile.exists()) logcatFile.readText() else ""
                            }.getOrDefault("")
                            val eventText = runCatching {
                                if (geteventFile.exists()) geteventFile.readText() else ""
                            }.getOrDefault("")
                            LiveCaptureRawOutput(
                                logcatRaw = logText,
                                geteventRaw = eventText,
                                dmesgPostRaw = dmesgPost,
                                captureDurationMs = (endMs - startMs).coerceAtLeast(0L),
                            )
                        }
                }
            } catch (_: Throwable) {
                null
            }
        }

    override suspend fun exportJsonToSdcard(
        fileName: String,
        content: String,
    ): ExportFileResult = withContext(Dispatchers.IO) {
        val sdcardDirPath = "/sdcard/FODANALYSER"
        val targetPath = "$sdcardDirPath/$fileName"

        // Always stage into app-private directory first (no storage permission needed).
        val stagingDir = File(context.filesDir, "fod_staging").apply { mkdirs() }
        val stagingFile = File(stagingDir, fileName)
        stagingFile.writeText(content, Charsets.UTF_8)

        val quotedStaging = shellQuote(stagingFile.absolutePath)
        val quotedDir = shellQuote(sdcardDirPath)
        val quotedTarget = shellQuote(targetPath)

        // Attempt atomic root copy to /sdcard/FODANALYSER
        val rootCopy = execRaw(
            "su",
            listOf(
                "-c",
                "mkdir -p $quotedDir && cp $quotedStaging $quotedTarget && chmod 0664 $quotedTarget",
            ),
            timeoutMs = 6_000L,
        )

        if (rootCopy.isSuccess) {
            MediaScannerConnection.scanFile(context, arrayOf(targetPath), arrayOf("application/json"), null)
            return@withContext ExportFileResult(
                success = true,
                targetPath = targetPath,
                usedRoot = true,
                error = null,
            )
        }

        // Fallback: direct JVM write if device allows legacy external storage
        val directResult = runCatching {
            @Suppress("DEPRECATION")
            val dir = File(Environment.getExternalStorageDirectory(), "FODANALYSER")
            if (!dir.exists()) dir.mkdirs()
            val outFile = File(dir, fileName)
            outFile.writeText(content, Charsets.UTF_8)
            MediaScannerConnection.scanFile(context, arrayOf(outFile.absolutePath), arrayOf("application/json"), null)
            outFile.absolutePath
        }
        if (directResult.isSuccess) {
            return@withContext ExportFileResult(
                success = true,
                targetPath = directResult.getOrDefault(targetPath),
                usedRoot = false,
                error = null,
            )
        }

        // Last resort: save in app external files dir and report exact error for /sdcard/FODANALYSER
        val appExtDir = context.getExternalFilesDir("FODANALYSER") ?: context.filesDir
        appExtDir.mkdirs()
        val fallbackFile = File(appExtDir, fileName)
        fallbackFile.writeText(content, Charsets.UTF_8)
        ExportFileResult(
            success = false,
            targetPath = fallbackFile.absolutePath,
            usedRoot = false,
            error = "Échec écriture dans $targetPath (copie locale : ${fallbackFile.absolutePath}) : ${rootCopy.stderr.ifBlank { directResult.exceptionOrNull()?.message ?: "permission refusée" }}",
        )
    }

    private fun execRaw(
        binary: String,
        args: List<String>,
        timeoutMs: Long,
    ): CommandResult {
        val startNs = System.nanoTime()
        var process: Process? = null
        return try {
            process = ProcessBuilder(listOf(binary) + args).start()
            val stdoutBuilder = StringBuilder()
            val stderrBuilder = StringBuilder()
            val outThread = Thread {
                process.inputStream.bufferedReader().use { reader ->
                    val buf = CharArray(4096)
                    var read: Int
                    while (reader.read(buf).also { read = it } != -1) {
                        if (stdoutBuilder.length < MAX_OUTPUT_CHARS) {
                            stdoutBuilder.append(buf, 0, minOf(read, MAX_OUTPUT_CHARS - stdoutBuilder.length))
                        }
                    }
                }
            }
            val errThread = Thread {
                process.errorStream.bufferedReader().use { reader ->
                    val buf = CharArray(2048)
                    var read: Int
                    while (reader.read(buf).also { read = it } != -1) {
                        if (stderrBuilder.length < MAX_ERROR_CHARS) {
                            stderrBuilder.append(buf, 0, minOf(read, MAX_ERROR_CHARS - stderrBuilder.length))
                        }
                    }
                }
            }
            outThread.start()
            errThread.start()
            val finished = process.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
            if (!finished) {
                process.destroyForcibly()
            }
            outThread.join(500L)
            errThread.join(500L)
            val durationMs = (System.nanoTime() - startNs) / 1_000_000L
            CommandResult(
                exitCode = if (finished) process.exitValue() else -1,
                stdout = stdoutBuilder.toString(),
                stderr = stderrBuilder.toString(),
                durationMs = durationMs,
                timedOut = !finished,
            )
        } catch (t: Throwable) {
            val durationMs = (System.nanoTime() - startNs) / 1_000_000L
            CommandResult(
                exitCode = -1,
                stdout = "",
                stderr = t.message ?: t.javaClass.simpleName,
                durationMs = durationMs,
                timedOut = false,
            )
        } finally {
            process?.destroy()
        }
    }

    companion object {
        private const val MAX_OUTPUT_CHARS = 2_000_000
        private const val MAX_ERROR_CHARS = 64_000

        fun shellQuote(value: String): String {
            return "'" + value.replace("'", "'\"'\"'") + "'"
        }
    }
}
