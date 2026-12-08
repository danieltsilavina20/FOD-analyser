package com.example.fod.root

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.media.MediaScannerConnection
import android.os.Build
import android.os.Environment
import androidx.core.content.ContextCompat
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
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
    val sysfsTimelineRaw: String = "",
    val surfaceFlingerSnapshotsRaw: String = "",
    val pidProcessMapRaw: String = "",
)

interface CommandRunner {
    suspend fun checkRootAccess(): RootCheckResult
    suspend fun execRoot(command: String, timeoutMs: Long = 10_000L): CommandResult
    suspend fun execShell(command: String, timeoutMs: Long = 8_000L): CommandResult
    suspend fun readFileBytesRoot(path: String, maxBytes: Int = 3 * 1024 * 1024): ByteArray?
    suspend fun readApkEntryBytesRoot(apkPath: String, entryName: String, maxBytes: Int = 2_000_000): ByteArray? = null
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
            ?: knownSuPaths.firstOrNull { runCatching { File(it).exists() }.getOrDefault(false) }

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
        readStreamRoot("head -c $maxBytes ${shellQuote(path)} 2>/dev/null", maxBytes, 5_000L)

    override suspend fun readApkEntryBytesRoot(
        apkPath: String,
        entryName: String,
        maxBytes: Int,
    ): ByteArray? = readStreamRoot(
        "unzip -p ${shellQuote(apkPath)} ${shellQuote(entryName)} 2>/dev/null | head -c $maxBytes",
        maxBytes,
        6_000L,
    )

    private suspend fun readStreamRoot(
        command: String,
        maxBytes: Int,
        timeoutMs: Long,
    ): ByteArray? = withContext(Dispatchers.IO) {
        var process: Process? = null
        try {
            process = ProcessBuilder("su", "-c", command)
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
            val finished = process.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
            if (!finished) {
                process.destroyForcibly()
                return@withContext null
            }
            if (total == 0) return@withContext null
            outStream.toByteArray()
        } catch (_: Throwable) {
            null
        } finally {
            runCatching { process?.destroy() }
        }
    }

    override suspend fun startLiveCapture(captureDir: File): LiveCaptureHandle? =
        withContext(Dispatchers.IO) {
            val errorFile = File(captureDir, "live_capture_error.txt")
            try {
                captureDir.mkdirs()
                errorFile.delete()
                val logcatFile = File(captureDir, "live_logcat.txt")
                val geteventFile = File(captureDir, "live_getevent.txt")
                val sysfsFile = File(captureDir, "live_sysfs.txt")
                val sfFile = File(captureDir, "live_sf_display.txt")
                val targetsFile = File(captureDir, "live_sysfs_targets.txt")
                val pidFile = File(captureDir, "live_pids.txt")
                val pollerFile = File(captureDir, "live_poller.sh")
                logcatFile.writeText("")
                geteventFile.writeText("")
                sysfsFile.writeText("")
                sfFile.writeText("")
                pidFile.writeText("")
                if (!targetsFile.exists()) targetsFile.writeText("")

                val logcatPath = shellQuote(logcatFile.absolutePath)
                val geteventPath = shellQuote(geteventFile.absolutePath)
                val sysfsPath = shellQuote(sysfsFile.absolutePath)
                val sfPath = shellQuote(sfFile.absolutePath)
                val targetsPath = shellQuote(targetsFile.absolutePath)
                val pidPath = shellQuote(pidFile.absolutePath)
                val pollerPath = shellQuote(pollerFile.absolutePath)

                pollerFile.writeText(
                    """
                    #!/system/bin/sh
                    trap 'exit 0' TERM INT HUP
                    tick=0
                    while true; do
                      if [ -s $targetsPath ]; then
                        ts_ms=${'$'}(date +%s%3N 2>/dev/null || echo 0)
                        while IFS= read -r node || [ -n "${'$'}node" ]; do
                          [ -z "${'$'}node" ] && continue
                          if [ -r "${'$'}node" ]; then
                            val=${'$'}(head -c 160 "${'$'}node" 2>/dev/null | tr '\n' ' ')
                            echo "${'$'}{ts_ms}|${'$'}{node}=${'$'}{val}" >> $sysfsPath
                          fi
                        done < $targetsPath
                      fi
                      if [ "${'$'}tick" -eq 4 ] || { [ "${'$'}tick" -gt 0 ] && [ "${'$'}((tick % 6))" -eq 0 ]; }; then
                        echo "===SF_SNAP_START:${'$'}tick===" >> $sfPath
                        (dumpsys SurfaceFlinger --layers 2>/dev/null || dumpsys SurfaceFlinger 2>/dev/null) | grep -iE 'udfps|fod|hbm|lhbm|dim|alpha|brightness|display|layer|hwc|composition|dataspace|fingerprint' | head -n 120 >> $sfPath 2>/dev/null || true
                        echo "===DISP_SNAP===" >> $sfPath
                        dumpsys display 2>/dev/null | grep -iE 'hbm|hdr|brightness|color|state|udfps|fod|dim' | head -n 70 >> $sfPath 2>/dev/null || true
                        echo "===SF_SNAP_END===" >> $sfPath
                      fi
                      tick=${'$'}((tick + 1))
                      sleep 0.25
                    done
                    """.trimIndent() + "\n"
                )

                // Single root invocation launches detached background workers (no inherited pipe FDs)
                val startCmd = """
                    rm -f $pidPath
                    if logcat -b kernel -t 1 >/dev/null 2>&1; then
                      LOG_BUFS="main,system,events,kernel,crash"
                    else
                      LOG_BUFS="main,system,events,crash"
                    fi
                    (trap '' HUP; exec </dev/null; exec logcat -v epoch -b "${'$'}LOG_BUFS" -T 1 > $logcatPath 2>&1) &
                    echo $! >> $pidPath
                    (trap '' HUP; exec </dev/null; exec getevent -lt > $geteventPath 2>&1) &
                    echo $! >> $pidPath
                    (trap '' HUP; exec </dev/null; exec sh $pollerPath >/dev/null 2>&1) &
                    echo $! >> $pidPath
                    echo "STARTED"
                """.trimIndent()

                val startRes = execRaw("su", listOf("-c", startCmd), timeoutMs = 5_000L)
                if (!startRes.isSuccess && !startRes.stdout.contains("STARTED")) {
                    runCatching {
                        errorFile.writeText(
                            "exit=${startRes.exitCode}, timedOut=${startRes.timedOut}, stderr=${startRes.stderr.take(300)}"
                        )
                    }
                    return@withContext null
                }
                val startMs = System.currentTimeMillis()

                object : LiveCaptureHandle {
                    override suspend fun stopAndCollect(): LiveCaptureRawOutput =
                        withContext(Dispatchers.IO) {
                            val stopCmd = """
                                if [ -f $pidPath ]; then
                                  for p in $(cat $pidPath); do
                                    pkill -TERM -P "${'$'}p" 2>/dev/null || true
                                    kill -TERM "${'$'}p" 2>/dev/null || true
                                  done
                                  sleep 0.25
                                  for p in $(cat $pidPath); do
                                    pkill -KILL -P "${'$'}p" 2>/dev/null || true
                                    kill -KILL "${'$'}p" 2>/dev/null || true
                                  done
                                fi
                            """.trimIndent()
                            execRaw("su", listOf("-c", stopCmd), timeoutMs = 4_000L)
                            val dmesgPost = execRaw(
                                "su",
                                listOf("-c", "dmesg -T 2>/dev/null || dmesg 2>/dev/null"),
                                timeoutMs = 6_000L,
                            ).stdout
                            val psSnapshot = execRaw(
                                "su",
                                listOf("-c", "ps -A -o PID,UID,NAME,ARGS 2>/dev/null || ps -A 2>/dev/null || ps 2>/dev/null"),
                                timeoutMs = 4_000L,
                            ).stdout
                            val endMs = System.currentTimeMillis()
                            val logText = runCatching {
                                if (logcatFile.exists()) readTailText(logcatFile, 512 * 1024) else ""
                            }.getOrDefault("")
                            val eventText = runCatching {
                                if (geteventFile.exists()) readTailText(geteventFile, 256 * 1024) else ""
                            }.getOrDefault("")
                            val sysfsText = runCatching {
                                if (sysfsFile.exists()) readTailText(sysfsFile, 256 * 1024) else ""
                            }.getOrDefault("")
                            val sfText = runCatching {
                                if (sfFile.exists()) readTailText(sfFile, 128 * 1024) else ""
                            }.getOrDefault("")
                            LiveCaptureRawOutput(
                                logcatRaw = logText,
                                geteventRaw = eventText,
                                dmesgPostRaw = dmesgPost,
                                captureDurationMs = (endMs - startMs).coerceAtLeast(1L),
                                sysfsTimelineRaw = sysfsText,
                                surfaceFlingerSnapshotsRaw = sfText,
                                pidProcessMapRaw = psSnapshot,
                            )
                        }
                }
            } catch (t: Throwable) {
                runCatching { errorFile.writeText(t.message ?: t.javaClass.simpleName) }
                null
            }
        }

    override suspend fun exportJsonToSdcard(
        fileName: String,
        content: String,
    ): ExportFileResult = withContext(Dispatchers.IO) {
        val sdcardDirPath = "/sdcard/FODANALYSER"
        val targetPath = "$sdcardDirPath/$fileName"

        // Stage into app-private directory first
        val stagingDir = File(context.filesDir, "fod_staging").apply { mkdirs() }
        val stagingFile = File(stagingDir, fileName)
        stagingFile.writeText(content, Charsets.UTF_8)

        // 1. If user granted standard/all-files storage access, write directly to external storage
        if (hasStorageAccess(context)) {
            val directResult = runCatching {
                @Suppress("DEPRECATION")
                val dir = File(Environment.getExternalStorageDirectory(), "FODANALYSER")
                if (!dir.exists()) dir.mkdirs()
                val outFile = File(dir, fileName)
                outFile.writeText(content, Charsets.UTF_8)
                MediaScannerConnection.scanFile(
                    context,
                    arrayOf(outFile.absolutePath),
                    arrayOf("application/json"),
                    null,
                )
                outFile.absolutePath
            }
            if (directResult.isSuccess) {
                return@withContext ExportFileResult(
                    success = true,
                    targetPath = targetPath,
                    usedRoot = false,
                    error = null,
                )
            }
        }

        // 2. Root atomic copy across standard /sdcard, /storage/emulated/0, and /data/media/0
        val quotedStaging = shellQuote(stagingFile.absolutePath)
        val rootCopy = execRaw(
            "su",
            listOf(
                "-c",
                """
                for base in /storage/emulated/0 /sdcard /data/media/0; do
                  if [ -d "${'$'}base" ]; then
                    mkdir -p "${'$'}base/FODANALYSER" && cp $quotedStaging "${'$'}base/FODANALYSER/$fileName" && chmod 0664 "${'$'}base/FODANALYSER/$fileName" && echo "OK:${'$'}base" && exit 0
                  fi
                done
                exit 1
                """.trimIndent(),
            ),
            timeoutMs = 6_000L,
        )

        if (rootCopy.isSuccess && rootCopy.stdout.contains("OK:")) {
            MediaScannerConnection.scanFile(context, arrayOf(targetPath), arrayOf("application/json"), null)
            return@withContext ExportFileResult(
                success = true,
                targetPath = targetPath,
                usedRoot = true,
                error = null,
            )
        }

        // 3. Fallback to app-specific external files dir
        val appExtDir = context.getExternalFilesDir("FODANALYSER") ?: context.filesDir
        appExtDir.mkdirs()
        val fallbackFile = File(appExtDir, fileName)
        runCatching { fallbackFile.writeText(content, Charsets.UTF_8) }
        ExportFileResult(
            success = false,
            targetPath = fallbackFile.absolutePath,
            usedRoot = false,
            error = "Échec écriture dans $targetPath (copie locale : ${fallbackFile.absolutePath}) : ${rootCopy.stderr.ifBlank { "autorisation stockage requise" }}",
        )
    }

    private fun readTailText(file: File, maxBytes: Int): String {
        val len = file.length()
        if (len <= maxBytes) return file.readText(Charsets.UTF_8)
        file.inputStream().use { ins ->
            val skip = (len - maxBytes).coerceAtLeast(0L)
            ins.skip(skip)
            return ins.readBytes().toString(Charsets.UTF_8)
        }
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
                runCatching {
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
            }
            val errThread = Thread {
                runCatching {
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
            }
            outThread.start()
            errThread.start()
            val finished = process.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
            if (!finished) {
                process.destroyForcibly()
            }
            outThread.join(400L)
            errThread.join(400L)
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
            runCatching { process?.destroy() }
        }
    }

    companion object {
        private const val MAX_OUTPUT_CHARS = 512_000
        private const val MAX_ERROR_CHARS = 32_000

        fun shellQuote(value: String): String {
            return "'" + value.replace("'", "'\"'\"'") + "'"
        }

        fun hasStorageAccess(context: Context): Boolean {
            return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                Environment.isExternalStorageManager()
            } else {
                ContextCompat.checkSelfPermission(
                    context,
                    Manifest.permission.WRITE_EXTERNAL_STORAGE,
                ) == PackageManager.PERMISSION_GRANTED
            }
        }

        fun isoNow(): String {
            val sdf = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US)
            sdf.timeZone = TimeZone.getTimeZone("UTC")
            return sdf.format(Date())
        }
    }
}
