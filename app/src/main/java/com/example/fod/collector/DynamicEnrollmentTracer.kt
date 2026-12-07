package com.example.fod.collector

import com.example.fod.model.DynamicEnrollmentTrace
import com.example.fod.model.SysfsTimelineSample
import com.example.fod.model.TouchEventSample
import com.example.fod.root.CommandRunner
import com.example.fod.root.LiveCaptureHandle
import com.example.fod.root.SuCommandRunner
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.File

class DynamicEnrollmentTracer(
    private val runner: CommandRunner,
) {
    private var captureHandle: LiveCaptureHandle? = null
    private var pollerJob: Job? = null
    private val sysfsSamples = mutableListOf<SysfsTimelineSample>()
    private var captureStartMs: Long = 0L
    private var captureStartIso: String = ""
    private var preEnrollDumpsys: String = ""
    private var inputDevicesRaw: String = ""
    private var launchMethod: String = "NONE"
    private var launchSuccess: Boolean = false

    suspend fun startCapture(
        scope: CoroutineScope,
        snapshot: StaticAuditSnapshot,
        captureDir: File,
    ): Boolean {
        sysfsSamples.clear()
        captureStartMs = System.currentTimeMillis()
        captureStartIso = SuCommandRunner.isoNow()

        preEnrollDumpsys = runner.execRoot("dumpsys fingerprint 2>/dev/null", 5_000L).stdout.take(16_000)
        inputDevicesRaw = runner.execRoot("cat /proc/bus/input/devices 2>/dev/null || getevent -p 2>/dev/null", 5_000L)
            .stdout.take(16_000)

        captureHandle = runner.startLiveCapture(captureDir)
        val monitoredNodes = snapshot.discoveredHbmNodePaths.take(12)
        if (monitoredNodes.isNotEmpty() && captureHandle != null) {
            val batchCmd = monitoredNodes.joinToString("; ") { path ->
                val q = SuCommandRunner.shellQuote(path)
                "echo \"$path=\$(cat $q 2>/dev/null | tr '\\n' ' ')\""
            }
            pollerJob = scope.launch(Dispatchers.IO) {
                while (isActive) {
                    try {
                        val res = runner.execRoot(batchCmd, 2_000L)
                        val offsetMs = System.currentTimeMillis() - captureStartMs
                        if (res.isSuccess) {
                            for (line in res.stdout.lines()) {
                                val idx = line.indexOf('=')
                                if (idx > 0) {
                                    val p = line.substring(0, idx).trim()
                                    val v = line.substring(idx + 1).trim()
                                    val base = snapshot.hbmBaselines[p]
                                    val changed = base != null && base != v
                                    synchronized(sysfsSamples) {
                                        if (sysfsSamples.size < 600 && (changed || sysfsSamples.none { it.path == p })) {
                                            sysfsSamples.add(
                                                SysfsTimelineSample(
                                                    offsetMs = offsetMs,
                                                    path = p,
                                                    value = v,
                                                    changedFromBaseline = changed,
                                                )
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    } catch (ce: CancellationException) {
                        throw ce
                    } catch (_: Throwable) {
                        // Never crash background capture if a sysfs node disappears
                    }
                    delay(220L)
                }
            }
        }
        return captureHandle != null
    }

    fun recordEnrollmentLaunch(method: String, success: Boolean) {
        launchMethod = method
        launchSuccess = success
    }

    suspend fun stopAndBuildTrace(
        snapshot: StaticAuditSnapshot,
        enrollmentAttempted: Boolean,
    ): DynamicEnrollmentTrace {
        pollerJob?.cancel()
        pollerJob = null

        val rawOutput = captureHandle?.stopAndCollect()
        captureHandle = null
        val endIso = SuCommandRunner.isoNow()

        val postDumpsys = runner.execRoot("dumpsys fingerprint 2>/dev/null", 5_000L).stdout.take(16_000)

        val logcatLines = parseFilteredLogcat(rawOutput?.logcatRaw.orEmpty())
        val touchSamples = parseTouchEvents(rawOutput?.geteventRaw.orEmpty())
        val dmesgDelta = computeDmesgDelta(snapshot.dmesgBaseline, rawOutput?.dmesgPostRaw.orEmpty())

        val challengeEvents = logcatLines.filter { l ->
            val ll = l.lowercase()
            ll.contains("challenge") || ll.contains("generatechallenge") || ll.contains("hat") || ll.contains("tee")
        }.take(60)

        val enrollCallbacks = logcatLines.filter { l ->
            val ll = l.lowercase()
            ll.contains("onenroll") || ll.contains("onacquired") || ll.contains("enroll") || ll.contains("udfps") || ll.contains("hbm") || ll.contains("fingerdown") || ll.contains("fingerup")
        }.take(120)

        val errorCallbacks = logcatLines.filter { l ->
            val ll = l.lowercase()
            ll.contains("onerror") || ll.contains("error") || ll.contains("failed") || ll.contains("exception") || ll.contains("denied") || ll.contains("timeout") || ll.contains("unable to")
        }.take(120)

        val hbmSnapshot = synchronized(sysfsSamples) { sysfsSamples.toList() }

        return DynamicEnrollmentTrace(
            enrollmentAttempted = enrollmentAttempted,
            enrollmentLaunchMethod = launchMethod,
            enrollmentLaunchSuccess = launchSuccess,
            captureStartIso = captureStartIso.ifBlank { SuCommandRunner.isoNow() },
            captureEndIso = endIso,
            captureDurationMs = rawOutput?.captureDurationMs ?: 0L,
            inputDevicesRaw = inputDevicesRaw,
            touchEventsCaptured = touchSamples,
            hbmSysfsTimeline = hbmSnapshot,
            logcatMatchedLines = logcatLines,
            dmesgDeltaMatchedLines = dmesgDelta,
            preEnrollFingerprintDumpsys = preEnrollDumpsys,
            postEnrollFingerprintDumpsys = postDumpsys,
            challengeEvents = challengeEvents,
            enrollCallbacks = enrollCallbacks,
            errorCallbacks = errorCallbacks,
        )
    }

    companion object {
        private val LOG_KEYWORDS = listOf(
            "fingerprint", "biometric", "udfps", "fod", "hbm", "lhbm", "dimlayer",
            "surfaceflinger", "display", "goodix", "fpc", "silead", "egis", "qfp",
            "qsee", "trusty", "tee", "keymaster", "gatekeeper", "auth", "enroll",
            "acquired", "challenge", "avc:", "hidl", "aidl", "binder", "systemui",
        )

        fun parseFilteredLogcat(raw: String): List<String> {
            return raw.lines()
                .map { it.trim() }
                .filter { line ->
                    line.isNotBlank() && LOG_KEYWORDS.any { kw -> line.contains(kw, ignoreCase = true) }
                }
                .take(800)
        }

        fun parseTouchEvents(raw: String): List<TouchEventSample> {
            val regex = Regex("""^\[\s*([\d.]+)\]\s+(/dev/input/\S+):\s+(\S+)\s+(\S+)\s+(.*)$""")
            val out = mutableListOf<TouchEventSample>()
            for (line in raw.lines()) {
                val m = regex.matchEntire(line.trim()) ?: continue
                val code = m.groupValues[4]
                if (code.contains("ABS_MT_") || code.contains("BTN_TOUCH") || code.contains("FINGER") || code.contains("KEY_")) {
                    out.add(
                        TouchEventSample(
                            timestampSec = m.groupValues[1],
                            device = m.groupValues[2],
                            eventType = m.groupValues[3],
                            code = code,
                            value = m.groupValues[5].trim(),
                            rawLine = line.trim().take(200),
                        )
                    )
                    if (out.size >= 400) break
                }
            }
            return out
        }

        fun computeDmesgDelta(baseline: String, post: String): List<String> {
            if (post.isBlank()) return emptyList()
            val baseSet = baseline.lines().map { it.trim() }.toHashSet()
            return post.lines()
                .map { it.trim() }
                .filter { line ->
                    line.isNotBlank() &&
                        line !in baseSet &&
                        (line.contains("fod", true) ||
                            line.contains("hbm", true) ||
                            line.contains("fp", true) ||
                            line.contains("fingerprint", true) ||
                            line.contains("goodix", true) ||
                            line.contains("drm", true) ||
                            line.contains("panel", true) ||
                            line.contains("backlight", true) ||
                            line.contains("avc:", true) ||
                            line.contains("tee", true) ||
                            line.contains("touch", true))
                }
                .take(250)
        }
    }
}
