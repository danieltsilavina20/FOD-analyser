package com.example.fod.collector

import com.example.fod.model.DynamicEnrollmentTrace
import com.example.fod.model.SysfsTimelineSample
import com.example.fod.model.TouchEventSample
import com.example.fod.root.CommandRunner
import com.example.fod.root.LiveCaptureHandle
import com.example.fod.root.SuCommandRunner
import java.io.File

class DynamicEnrollmentTracer(
    private val runner: CommandRunner,
) {
    private var captureHandle: LiveCaptureHandle? = null
    private var captureDirRef: File? = null
    private var captureStartMs: Long = 0L
    private var captureStartIso: String = ""
    private var preEnrollDumpsys: String = ""
    private var inputDevicesRaw: String = ""
    private var launchMethod: String = "NONE"
    private var launchSuccess: Boolean = false

    suspend fun startCapture(
        snapshot: StaticAuditSnapshot,
        captureDir: File,
    ): Boolean {
        captureStartMs = System.currentTimeMillis()
        captureStartIso = SuCommandRunner.isoNow()
        captureDirRef = captureDir

        preEnrollDumpsys = runner.execRoot("dumpsys fingerprint 2>/dev/null", 5_000L).stdout.take(16_000)
        inputDevicesRaw = runner.execRoot("cat /proc/bus/input/devices 2>/dev/null || getevent -p 2>/dev/null", 5_000L)
            .stdout.take(16_000)

        runCatching {
            captureDir.mkdirs()
            val monitoredNodes = prioritizeSysfsTargets(snapshot.discoveredHbmNodePaths).take(16)
            File(captureDir, "live_sysfs_targets.txt").writeText(monitoredNodes.joinToString("\n"))
        }

        captureHandle = runner.startLiveCapture(captureDir)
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
        val rawOutput = captureHandle?.stopAndCollect()
        captureHandle = null
        val endIso = SuCommandRunner.isoNow()
        val liveCaptureError = if (rawOutput == null && enrollmentAttempted) {
            runCatching {
                captureDirRef?.let { dir ->
                    File(dir, "live_capture_error.txt").takeIf { it.exists() }?.readText()?.trim()
                }
            }.getOrNull()
        } else null

        val postDumpsys = runner.execRoot("dumpsys fingerprint 2>/dev/null", 5_000L).stdout.take(16_000)

        val logcatLines = parseFilteredLogcat(rawOutput?.logcatRaw.orEmpty())
        val touchSamples = parseTouchEvents(rawOutput?.geteventRaw.orEmpty())
        val dmesgDelta = computeDmesgDelta(snapshot.dmesgBaseline, rawOutput?.dmesgPostRaw.orEmpty())
        val hbmTimeline = parseSysfsTimeline(
            raw = rawOutput?.sysfsTimelineRaw.orEmpty(),
            baselines = snapshot.hbmBaselines,
            captureStartMs = captureStartMs,
        )
        val (duringSf, duringDisp) = selectBestSfAndDisplaySnapshot(rawOutput?.surfaceFlingerSnapshotsRaw.orEmpty())

        val pidMap = parsePidProcessMap(rawOutput?.pidProcessMapRaw.orEmpty())

        val challengeEvents = logcatLines.filter { l ->
            val ll = l.lowercase()
            ll.contains("challenge") || ll.contains("generatechallenge") || ll.contains("hat") ||
                ll.contains("preenroll") || ll.contains("qsee") ||
                ll.contains("fingerprintenrollclient") || ll.contains("fingerprint_enroll") ||
                ll.contains("[caentry]") || ll.contains("invokecommand")
        }.take(80)

        val enrollCallbacks = logcatLines.filter { l ->
            val ll = l.lowercase()
            ll.contains("onenroll") || ll.contains("onacquired") || ll.contains("enroll") ||
                ll.contains("udfps") || ll.contains("hbm") || ll.contains("fingerdown") ||
                ll.contains("fingerup") || ll.contains("fingerprintcallback") || ll.contains("gf_hal")
        }.take(140)

        val errorCallbacks = logcatLines.filter { l ->
            val ll = l.lowercase()
            !isSelfNoise(ll) &&
                isFodRelevantBinderLine(l, pidMap) && (
                ll.contains("onerror") || ll.contains("callback null") || ll.contains("ondisabled is null") ||
                    ll.contains("failed") || ll.contains("exception") || ll.contains("denied") ||
                    ll.contains("timeout") || ll.contains("unable to") || ll.contains("error -") ||
                    ll.contains("not connected")
                )
        }.take(140)

        val binderErrors = logcatLines.filter { l ->
            val ll = l.lowercase()
            !isSelfNoise(ll) &&
                isFodRelevantBinderLine(l, pidMap) && (
                ll.contains("callback null") || ll.contains("ondisabled is null") ||
                    ll.contains("bufferqueueproducer") || ll.contains("deadobject") ||
                    ll.contains("transactiontoolarge") || ll.contains("ipcthreadstate") ||
                    ll.contains("hwservicemanager") || ll.contains("servicemanager") ||
                    (ll.contains("binder") && (ll.contains("error") || ll.contains("failed") || ll.contains("denied")))
                )
        }.take(80)

        val eventLogs = (listOfNotNull(liveCaptureError?.let { "live_capture_start_error: $it" }) +
            logcatLines.filter { l ->
                val ll = l.lowercase()
                ll.contains("am_focused_activity") || ll.contains("biometric") ||
                    ll.contains("fingerprint") || ll.contains("udfps")
            }.filter { l ->
                l.contains(" I ", false) && (l.contains("am_") || l.contains("wm_") || l.contains("sysui_") || l.contains("biometric"))
            }).take(60)

        val progressSteps = extractEnrollmentProgressSteps(
            logcatLines = logcatLines,
            preDumpsys = preEnrollDumpsys,
            postDumpsys = postDumpsys,
        )

        val allLinesForPidResolution = (enrollCallbacks + errorCallbacks + challengeEvents +
            snapshot.selinuxPermissions.avcDenialsMatched + logcatLines.take(120)).distinct()
        val resolvedPids = resolvePidsFromSnapshot(
            psRaw = rawOutput?.pidProcessMapRaw.orEmpty(),
            logLines = allLinesForPidResolution,
        )

        return DynamicEnrollmentTrace(
            enrollmentAttempted = enrollmentAttempted,
            enrollmentLaunchMethod = launchMethod,
            enrollmentLaunchSuccess = launchSuccess,
            captureStartIso = captureStartIso.ifBlank { SuCommandRunner.isoNow() },
            captureEndIso = endIso,
            captureDurationMs = rawOutput?.captureDurationMs ?: 0L,
            inputDevicesRaw = inputDevicesRaw,
            touchEventsCaptured = touchSamples,
            hbmSysfsTimeline = hbmTimeline,
            logcatMatchedLines = logcatLines,
            dmesgDeltaMatchedLines = dmesgDelta,
            preEnrollFingerprintDumpsys = preEnrollDumpsys,
            postEnrollFingerprintDumpsys = postDumpsys,
            challengeEvents = challengeEvents,
            enrollCallbacks = enrollCallbacks,
            errorCallbacks = errorCallbacks,
            duringEnrollDisplayDump = duringDisp,
            duringEnrollSurfaceFlingerDump = duringSf,
            resolvedPids = resolvedPids,
            enrollmentProgressSteps = progressSteps,
            binderErrorBreakdown = binderErrors,
            eventLogsMatched = eventLogs,
        )
    }

    companion object {
        private val LOG_KEYWORDS = listOf(
            "fingerprint", "biometric", "udfps", "fod", "hbm", "lhbm", "dimlayer",
            "surfaceflinger", "display", "goodix", "fpc", "silead", "egis", "qfp",
            "qsee", "trusty", "tee", "keymaster", "gatekeeper", "auth", "enroll",
            "acquired", "challenge", "avc:", "hidl", "aidl", "binder", "systemui",
            "bufferqueueproducer", "gf_hal", "fingerprintcallback", "udfpsdisplaymode",
        )

        private val LOGCAT_PID_REGEX = Regex("""^\d+\.\d+\s+(\d+)\s+\d+\s+[VDIWEFA]\s+""")

        fun isSelfNoise(lowerLine: String): Boolean {
            return lowerLine.contains("fodanalyzer") ||
                lowerLine.contains("com.topjohnwu.magisk") ||
                lowerLine.contains("above allowed toast quota") ||
                lowerLine.contains("live_logcat") ||
                lowerLine.contains("live_sysfs")
        }

        private val FOD_BINDER_KEYWORDS = listOf(
            "fingerprint", "biometric", "udfps", "fod", "goodix", "qsee", "trusty",
            "surfaceflinger", "bufferqueueproducer", "hwservice", "gf_hal",
        )

        private val FOD_RELEVANT_PROCESS_KEYWORDS = listOf(
            "fingerprint", "biometric", "settings", "systemui", "system_server",
            "surfaceflinger", "goodix", "qsee", "tee", "hwservice", "servicemanager",
            "fpc", "silead", "egis",
        )

        private val NON_FOD_NOISE_LINE_MARKERS = listOf(
            "com.google.android.gms", "gmsclient", "nullbinder", "lockbox.service",
            "com.android.vending", "com.facebook.", "com.whatsapp", "org.telegram",
            "nekogram", "com.android.chrome",
        )

        private val NON_FOD_PROCESS_KEYWORDS = listOf(
            "gms", "vending", "facebook", "telegram", "nekogram",
            "chrome", "whatsapp", "launcher", "googlequicksearchbox", "keep",
        )

        fun isFodRelevantBinderLine(line: String, pidProcessMap: Map<String, String>): Boolean {
            val ll = line.lowercase()
            if (isSelfNoise(ll)) return false
            if (FOD_BINDER_KEYWORDS.any { ll.contains(it) }) return true
            if (NON_FOD_NOISE_LINE_MARKERS.any { ll.contains(it) }) return false

            val pid = LOGCAT_PID_REGEX.find(line)?.groupValues?.get(1)
            val procName = pid?.let { pidProcessMap[it] }?.lowercase()
            if (ll.contains("ipcthreadstate") && ll.contains("oneway function results")) {
                return procName != null && FOD_RELEVANT_PROCESS_KEYWORDS.any { procName.contains(it) }
            }
            if (ll.contains("activitymanager") && ll.contains("sent binder code")) {
                return false
            }
            if (procName != null && FOD_RELEVANT_PROCESS_KEYWORDS.none { procName.contains(it) }) {
                val isGenericBinderNoise = ll.contains("binder") ||
                    ll.contains("deadobject") ||
                    ll.contains("transactiontoolarge")
                if (isGenericBinderNoise || NON_FOD_PROCESS_KEYWORDS.any { procName.contains(it) }) {
                    return false
                }
            }
            return true
        }

        fun parseFilteredLogcat(raw: String): List<String> {
            return raw.lines()
                .map { it.trim() }
                .filter { line ->
                    if (line.isBlank()) return@filter false
                    val ll = line.lowercase()
                    !isSelfNoise(ll) && LOG_KEYWORDS.any { kw -> ll.contains(kw) }
                }
                .take(900)
        }

        fun prioritizeSysfsTargets(paths: List<String>): List<String> {
            return paths.asSequence()
                .map { it.trim() }
                .filter { p ->
                    p.startsWith("/sys/") &&
                        !p.contains("/of_node/", ignoreCase = true) &&
                        !p.endsWith("/fod_test", ignoreCase = true) &&
                        !p.contains("%d") &&
                        !p.contains("trace_marker", ignoreCase = true)
                }
                .distinct()
                .sortedBy { p ->
                    val pl = p.lowercase()
                    val isRegulator = pl.startsWith("/sys/class/regulator/")
                    val nodePriority = when {
                        pl.endsWith("/fod_ui") || pl.endsWith("/hbm") || pl.endsWith("/hbm_mode") || pl.endsWith("/lhbm") -> 0
                        pl.endsWith("/disp_param") || pl.endsWith("/fp_state") || pl.contains("dimlayer") -> 1
                        pl.endsWith("/brightness") -> 2
                        pl.contains("fod") || pl.contains("hbm") || pl.contains("udfps") -> 3
                        else -> 4
                    }
                    val locationPenalty = if (isRegulator) 10 else 0
                    nodePriority + locationPenalty
                }
                .toList()
        }

        fun parseSysfsTimeline(
            raw: String,
            baselines: Map<String, String>,
            captureStartMs: Long,
        ): List<SysfsTimelineSample> {
            if (raw.isBlank()) return emptyList()
            val out = mutableListOf<SysfsTimelineSample>()
            val seenInitial = hashSetOf<String>()
            val lastLoggedValue = hashMapOf<String, String>()
            for (line in raw.lines()) {
                val pipeIdx = line.indexOf('|')
                val eqIdx = line.indexOf('=')
                if (pipeIdx <= 0 || eqIdx <= pipeIdx + 1) continue
                val tsMs = line.substring(0, pipeIdx).trim().toLongOrNull() ?: 0L
                val path = line.substring(pipeIdx + 1, eqIdx).trim()
                if (path.contains("/of_node/", ignoreCase = true) || path.endsWith("/fod_test")) continue
                val value = line.substring(eqIdx + 1).trim()
                if (StaticSystemCollector.isSysfsErrorOutput(value)) continue
                val base = baselines[path] ?: continue
                if (StaticSystemCollector.isSysfsErrorOutput(base)) continue

                val changed = base != value
                val valueChangedSinceLast = lastLoggedValue[path] != value
                val offsetMs = if (tsMs > captureStartMs) tsMs - captureStartMs else 0L
                if (seenInitial.add(path) || (changed && valueChangedSinceLast)) {
                    lastLoggedValue[path] = value
                    out.add(
                        SysfsTimelineSample(
                            offsetMs = offsetMs,
                            path = path,
                            value = value,
                            changedFromBaseline = changed,
                        )
                    )
                    if (out.size >= 600) break
                }
            }
            return out
        }

        fun selectBestSfAndDisplaySnapshot(raw: String): Pair<String, String> {
            if (raw.isBlank()) return "" to ""
            var bestSf = ""
            var bestDisp = ""
            var bestScore = -1
            var currentSf = StringBuilder()
            var currentDisp = StringBuilder()
            var section = ""

            fun finalizeBlock() {
                val sfStr = currentSf.toString().trim()
                if (sfStr.isBlank()) return
                val score = sfStr.lines().sumOf { l ->
                    val ll = l.lowercase()
                    when {
                        ll.contains("fodanalyzer") -> -20
                        ll.contains("udfpscontrolleroverlay") -> 18
                        ll.contains("fingerprintenroll") -> 10
                        ll.contains("hwc layers") || ll.contains("composition=") -> 6
                        ll.contains("udfps") || ll.contains("fod") || ll.contains("hbm") || ll.contains("lhbm") -> 5
                        ll.contains("dim layer") -> 3
                        else -> 0
                    }.toInt()
                }
                if (score >= bestScore) {
                    bestScore = score
                    bestSf = sfStr.take(12_000)
                    bestDisp = currentDisp.toString().trim().take(8_000)
                }
            }

            for (line in raw.lines()) {
                when {
                    line.startsWith("===SF_SNAP_START:") -> {
                        currentSf.clear()
                        currentDisp.clear()
                        section = "SF"
                    }
                    line == "===DISP_SNAP===" -> section = "DISP"
                    line == "===SF_SNAP_END===" -> {
                        finalizeBlock()
                        section = ""
                    }
                    section == "SF" -> currentSf.appendLine(line)
                    section == "DISP" -> currentDisp.appendLine(line)
                }
            }
            return bestSf to bestDisp
        }

        fun parsePidProcessMap(psRaw: String): Map<String, String> {
            val psMap = linkedMapOf<String, String>()
            var pidFirstFormat = false
            for (line in psRaw.lines()) {
                val trimmed = line.trim()
                if (trimmed.isBlank()) continue
                if (trimmed.startsWith("PID", ignoreCase = true) || trimmed.startsWith("USER", ignoreCase = true)) {
                    pidFirstFormat = trimmed.startsWith("PID", ignoreCase = true)
                    continue
                }
                val parts = trimmed.split(Regex("\\s+"), limit = 9)
                val pidIdx = parts.indexOfFirst { it.all(Char::isDigit) }
                if (pidIdx < 0) continue
                val pidToken = parts[pidIdx]
                val name = when {
                    pidFirstFormat || pidIdx == 0 -> {
                        // ps -A -o PID,UID,NAME,ARGS
                        val afterUid = if (parts.size >= 3) parts.drop(2) else parts.drop(1)
                        afterUid.distinct().joinToString(" ").trim()
                    }
                    else -> {
                        // ps -A (USER PID PPID ... NAME)
                        parts.lastOrNull().orEmpty().trim()
                    }
                }
                if (name.isNotBlank()) {
                    psMap[pidToken] = name.take(160)
                }
            }
            return psMap
        }

        fun resolvePidsFromSnapshot(psRaw: String, logLines: List<String>): Map<String, String> {
            val psMap = parsePidProcessMap(psRaw)

            val referencedPids = linkedSetOf<String>()
            val avcPidRegex = Regex("""\bpid=(\d+)""")
            for (line in logLines) {
                LOGCAT_PID_REGEX.find(line)?.groupValues?.get(1)?.let { referencedPids.add(it) }
                avcPidRegex.find(line)?.groupValues?.get(1)?.let { referencedPids.add(it) }
            }

            val resolved = linkedMapOf<String, String>()
            for (pid in referencedPids) {
                psMap[pid]?.let { resolved[pid] = it }
            }
            return resolved
        }

        fun extractEnrollmentProgressSteps(
            logcatLines: List<String>,
            preDumpsys: String,
            postDumpsys: String,
        ): List<String> {
            val steps = mutableListOf<String>()
            for (line in logcatLines) {
                val ll = line.lowercase()
                if (ll.contains("onenrollresult") ||
                    (ll.contains("enroll") && ll.contains("remaining=")) ||
                    ll.contains("onacquired") ||
                    ll.contains("fingerprintcallback") ||
                    ll.contains("udfpsdisplaymode")
                ) {
                    steps.add(line.take(260))
                }
            }
            val preStats = extractPrintsStats(preDumpsys)
            val postStats = extractPrintsStats(postDumpsys)
            if (preStats != null && postStats != null) {
                steps.add("dumpsys_delta: pre=($preStats) -> post=($postStats)")
            }
            return steps.distinct().take(80)
        }

        fun extractPrintsStats(dumpsys: String): String? {
            if (dumpsys.isBlank()) return null
            val legacy = Regex("""prints:\s*\[([^\]]+)\]""").find(dumpsys)
            if (legacy != null) return legacy.groupValues[1].trim()
            val json = Regex(""""prints"\s*:\s*\[([^\]]+)\]""").find(dumpsys) ?: return null
            return json.groupValues[1].trim()
        }

        private fun extractTotalPrintCount(dumpsys: String): Int? {
            if (dumpsys.isBlank()) return null
            val matches = Regex("""(?:count=|"count"\s*:\s*)(\d+)""").findAll(dumpsys).toList()
            if (matches.isEmpty()) return null
            return matches.sumOf { it.groupValues[1].toIntOrNull() ?: 0 }
        }

        fun hasRealEnrollProgress(
            logcatLines: List<String>,
            enrollCallbacks: List<String>,
            preDumpsys: String,
            postDumpsys: String,
        ): Boolean {
            val combined = enrollCallbacks + logcatLines
            if (combined.any {
                    it.contains("onEnrollResult", ignoreCase = true) ||
                        Regex("""remaining[=:]\s*\d+""", RegexOption.IGNORE_CASE).containsMatchIn(it)
                }
            ) {
                return true
            }
            val preCount = extractTotalPrintCount(preDumpsys)
            val postCount = extractTotalPrintCount(postDumpsys)
            if (preCount != null && postCount != null && postCount > preCount) return true

            val preEnrollCount = Regex("""enroll=(\d+)""").find(preDumpsys)?.groupValues?.get(1)?.toIntOrNull()
            val postEnrollCount = Regex("""enroll=(\d+)""").find(postDumpsys)?.groupValues?.get(1)?.toIntOrNull()
            return preEnrollCount != null && postEnrollCount != null && postEnrollCount > preEnrollCount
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
