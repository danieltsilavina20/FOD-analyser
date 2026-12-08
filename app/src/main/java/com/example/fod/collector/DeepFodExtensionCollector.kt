package com.example.fod.collector

import com.example.fod.model.CollectorExecutionEntry
import com.example.fod.model.FileMetadataEntry
import com.example.fod.model.OverlayApkInspection
import com.example.fod.model.PackageEntry
import com.example.fod.model.ParsedAvcDenial
import com.example.fod.model.ProcessEntry
import com.example.fod.model.PropTargetCheck
import com.example.fod.model.ProprietaryExtensionAudit
import com.example.fod.model.TeeDetailedAudit
import com.example.fod.root.CommandRunner
import com.example.fod.root.SuCommandRunner
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.zip.ZipFile

/**
 * Deep read-only collector targeting:
 * 1) Proprietary FOD/HBM extensions & RRO/SystemUI APK resources.arsc keys
 * 2) TEE (qseecomd / keymaster / gatekeeper) & /mnt/vendor/persist labels/mounts
 * 3) Full SELinux avc: denied parsing + sepolicy *_contexts mappings
 */
class DeepFodExtensionCollector {

    suspend fun collectProprietaryExtensions(
        runner: CommandRunner,
        log: MutableList<CollectorExecutionEntry>,
        allProps: Map<String, String>,
        packages: List<PackageEntry>,
        overlayLines: List<String>,
        halInterfaces: List<String>,
        aidlServices: List<String>,
    ): ProprietaryExtensionAudit {
        // 1. Check sysfs/file targets configured via system properties (e.g. persist.sys.hbmservice_file)
        val pathProps = allProps.entries.filter { (k, v) ->
            val kl = k.lowercase()
            val vl = v.trim()
            (vl.startsWith("/sys/") || vl.startsWith("/dev/") || vl.startsWith("/vendor/") || vl.startsWith("/mnt/")) &&
                (kl.contains("hbm") || kl.contains("fod") || kl.contains("udfps") || kl.contains("fp") || kl.contains("backlight") || kl.contains("display"))
        }

        val targetChecks = mutableListOf<PropTargetCheck>()
        if (pathProps.isNotEmpty()) {
            val script = pathProps.take(15).joinToString("\n") { (k, v) ->
                val q = SuCommandRunner.shellQuote(v.trim())
                """
                if [ -e $q ]; then
                  if [ -r $q ]; then
                    val_out=$(head -c 160 $q 2>&1 | tr '\n' ' ')
                    echo "PROP_CHECK|$k|$v|1|1|${'$'}val_out"
                  else
                    echo "PROP_CHECK|$k|$v|1|0|permission_denied"
                  fi
                else
                  echo "PROP_CHECK|$k|$v|0|0|ENOENT_missing_target"
                fi
                """.trimIndent()
            }
            val t0 = System.currentTimeMillis()
            val res = runner.execRoot(script, 5_000L)
            log.add(
                CollectorExecutionEntry(
                    collectorId = "prop_target_path_checks",
                    status = if (res.isSuccess) "VERIFIED" else "PARTIAL",
                    commandOrSource = "probe sysfs/dev paths from getprop",
                    durationMs = System.currentTimeMillis() - t0,
                    exitCode = res.exitCode,
                    note = null,
                )
            )
            for (line in res.stdout.lines()) {
                if (!line.startsWith("PROP_CHECK|")) continue
                val parts = line.split("|", limit = 6)
                if (parts.size < 6) continue
                targetChecks.add(
                    PropTargetCheck(
                        propertyKey = parts[1],
                        configuredPath = parts[2],
                        exists = parts[3] == "1",
                        readable = parts[4] == "1",
                        valueOrError = parts[5].trim(),
                    )
                )
            }
        }

        // 2. Inspect active RRO overlay APKs + SystemUI/Settings APK resources.arsc keys in pure Kotlin
        val noisyOverlayTokens = listOf(
            "documentsui", "networkstack", "launcher", "theme_picker", "clock",
            "wallpaper", "navbar", "telephony", "wifi", "tethering", "webview",
            "pixel_sounds", "photopicker", "cellbroadcast", "permissioncontroller",
            "safetycenter", "captiveportal", "fodanalyzer", "managedprovisioning",
            "companions", "carrierconfig", "ims", "messaging",
        )
        val activeOverlayNames = overlayLines
            .filter { it.startsWith("[x]") }
            .map { it.removePrefix("[x]").trim() }
            .filter { ov ->
                val l = ov.lowercase()
                !noisyOverlayTokens.any { l.contains(it) } &&
                    (l.contains("systemui") || l.contains("settings") || l.contains("udfps") ||
                        l.contains("fod") || l.contains("aod") || l.contains("treble") ||
                        l.contains("xiaomi") || l.contains("tucana") || l.contains("rro_vendor") ||
                        l.contains("rro_product") || l.contains("gsi.overlay") || l == "android" ||
                        l.startsWith("android."))
            }
            .sortedBy { ov ->
                val l = ov.lowercase()
                when {
                    l.contains("fod") || l.contains("udfps") || l.contains("tucana") -> 0
                    l.contains("rro_vendor") || l.contains("gsi.overlay") -> 1
                    l.contains("systemui") || l.contains("rro_product") -> 2
                    l.contains("settings") || l.contains("xiaomi") || l.contains("treble") -> 3
                    else -> 4
                }
            }
            .distinct()
            .take(22)

        val candidateApks = linkedMapOf<String, String>()
        packages.filter { pkg ->
            val pl = pkg.packageName.lowercase()
            !pl.contains("fodanalyzer") && (
                pl == "com.android.systemui" ||
                    pl == "com.android.settings" ||
                    pl.contains("xiaomi") ||
                    pl.contains("fod") ||
                    pl.contains("udfps")
                )
        }.forEach { pkg ->
            if (!pkg.apkPath.isNullOrBlank()) {
                candidateApks[pkg.packageName] = pkg.apkPath
            }
        }

        if (activeOverlayNames.isNotEmpty()) {
            val pmOverlayPaths = runner.execRoot(
                activeOverlayNames.joinToString("; ") { ov ->
                    val cleanOv = ov.substringBefore(' ').trim()
                    val q = SuCommandRunner.shellQuote(cleanOv)
                    "p=$(pm path $q 2>/dev/null | head -n 1 | sed 's/^package://'); echo \"OV_PATH|$cleanOv|${'$'}p\""
                },
                8_000L,
            )
            for (line in pmOverlayPaths.stdout.lines()) {
                if (!line.startsWith("OV_PATH|")) continue
                val parts = line.split("|", limit = 3)
                if (parts.size == 3 && parts[2].isNotBlank()) {
                    candidateApks[parts[1]] = parts[2].trim()
                }
            }
        }

        val overlayDirProbe = runner.execRoot(
            "find /vendor/overlay /system_ext/overlay /system/system_ext/overlay /product/overlay -maxdepth 3 -type f -name '*.apk' 2>/dev/null | " +
                "grep -iE 'systemui|settings|tucana|fod|udfps|gsi' | head -n 15 || true",
            5_000L,
        )
        for (apkLine in overlayDirProbe.stdout.lines()) {
            val path = apkLine.trim()
            if (path.isBlank() || path.contains("fodanalyzer", ignoreCase = true)) continue
            if (candidateApks.values.none { it == path }) {
                val label = "overlay:${path.substringAfterLast('/').removeSuffix(".apk")}"
                candidateApks[label] = path
            }
        }

        val inspectedOverlays = mutableListOf<OverlayApkInspection>()
        for ((pkg, apkPath) in candidateApks.entries.take(20)) {
            if (pkg.contains("fodanalyzer", ignoreCase = true)) continue
            val keys = inspectApkArscKeys(apkPath, runner)
            if (keys.isNotEmpty()) {
                inspectedOverlays.add(
                    OverlayApkInspection(
                        packageOrTarget = pkg,
                        apkPath = apkPath,
                        matchedArscKeys = keys,
                    )
                )
            }
        }

        // 3. Collect vendor/proprietary extension interfaces & Settings/SystemUI FOD clues
        val vendorExtIfaces = (halInterfaces + aidlServices)
            .filter {
                val l = it.lowercase()
                l.contains("extension") || l.contains("goodix") || l.contains("fpc") ||
                    l.contains("xiaomi") || l.contains("oplus") || l.contains("oppo") ||
                    l.contains("touch") || l.contains("displayfeature") || l.contains("biometrics")
            }
            .distinct()
            .take(30)

        val settingsSysUiClues = buildList {
            for (pkg in packages) {
                if (!pkg.packageName.contains("fodanalyzer", true) &&
                    (pkg.packageName.contains("xiaomi", true) || pkg.packageName.contains("parts", true) || pkg.packageName.contains("fod", true))
                ) {
                    add("package:${pkg.packageName}=${pkg.apkPath}")
                }
            }
            for (check in targetChecks) {
                add("prop_target:${check.propertyKey}=${check.configuredPath}(exists=${check.exists},readable=${check.readable})")
            }
            allProps.entries
                .filter { (k, _) ->
                    val kl = k.lowercase()
                    kl.startsWith("init.svc.fps_hal") ||
                        kl.startsWith("persist.vendor.fingerprint.") ||
                        kl.startsWith("persist.vendor.sys.fp.") ||
                        kl.startsWith("persist.sys.phh.fod") ||
                        kl.startsWith("persist.sys.udfps") ||
                        kl.startsWith("persist.sys.hbm")
                }
                .sortedBy { it.key }
                .take(25)
                .forEach { (k, v) -> add("prop:$k=$v") }
        }

        return ProprietaryExtensionAudit(
            propTargetPathChecks = targetChecks,
            activeRroApksInspected = inspectedOverlays,
            settingsAndSystemUiFodClues = settingsSysUiClues,
            vendorExtensionInterfaces = vendorExtIfaces,
        )
    }

    suspend fun collectTeeDetailedAudit(
        runner: CommandRunner,
        log: MutableList<CollectorExecutionEntry>,
        allProcesses: List<ProcessEntry>,
    ): TeeDetailedAudit {
        val mountRes = runner.execRoot(
            "mount 2>/dev/null | grep -iE 'persist|vendor|mnt|fpc|goodix' | head -n 40 || true",
            4_000L,
        )
        val persistLabelsRes = runner.execRoot(
            "ls -ldZ /mnt/vendor/persist /persist /mnt/vendor/persist/fpc /mnt/vendor/persist/goodix /data/vendor/goodix /data/vendor/fpc 2>/dev/null || true; " +
                "ls -laZ /mnt/vendor/persist /mnt/vendor/persist/fpc /mnt/vendor/persist/goodix 2>/dev/null | head -n 40 || true",
            5_000L,
        )
        val aidlFpRes = runner.execRoot(
            "dumpsys android.hardware.biometrics.fingerprint.IFingerprint/default 2>/dev/null | head -n 120 || true",
            5_000L,
        )
        val teeLogsRes = runner.execRoot(
            "(dmesg 2>/dev/null; logcat -d -b all 2>/dev/null) | grep -iE 'qseecom|qsee|keymaster|gatekeeper|trusty|rpmb|goodix_ta|unlabeled.*persist' | tail -n 100 || true",
            7_000L,
        )

        log.add(
            CollectorExecutionEntry(
                collectorId = "tee_and_persist_audit",
                status = if (mountRes.isSuccess || persistLabelsRes.isSuccess) "VERIFIED" else "PARTIAL",
                commandOrSource = "mount + ls -laZ /mnt/vendor/persist + dumpsys IFingerprint/default + TEE logs",
                durationMs = mountRes.durationMs + persistLabelsRes.durationMs + aidlFpRes.durationMs + teeLogsRes.durationMs,
                exitCode = aidlFpRes.exitCode,
                note = null,
            )
        )

        val persistMeta = persistLabelsRes.stdout.lines()
            .map { it.trim() }
            .filter { it.isNotBlank() && !it.startsWith("total ") && !it.endsWith(":") }
            .mapNotNull { line ->
                val parts = line.split(Regex("\\s+"))
                if (parts.size < 4) return@mapNotNull null
                val name = parts.lastOrNull() ?: return@mapNotNull null
                if (name == "." || name == "..") return@mapNotNull null
                FileMetadataEntry(
                    path = name,
                    partition = if (line.contains("persist")) "persist" else "data_vendor",
                    sizeBytes = parts.firstOrNull { it.length > 1 && it.all(Char::isDigit) }?.toLongOrNull(),
                    permissions = parts.firstOrNull(),
                    selinuxLabel = parts.firstOrNull { it.contains("u:") },
                    symlinkTarget = null,
                )
            }
            .take(60)

        val teeProcs = allProcesses.filter { proc ->
            val n = proc.processName.lowercase()
            n.contains("qsee") || n.contains("tee") || n.contains("keymaster") || n.contains("gatekeeper") || n.contains("weaver")
        }

        return TeeDetailedAudit(
            persistMounts = mountRes.stdout.lines().map { it.trim() }.filter { it.isNotBlank() },
            persistAndVendorLabels = persistMeta,
            aidlFingerprintServiceDump = aidlFpRes.stdout.trim().take(12_000),
            teeDmesgAndLogcatLines = teeLogsRes.stdout.lines().map { it.trim() }.filter { it.isNotBlank() }.take(100),
            qseeAndKeymasterProcesses = teeProcs,
        )
    }

    suspend fun collectAllAvcAndContexts(
        runner: CommandRunner,
        log: MutableList<CollectorExecutionEntry>,
    ): Triple<List<String>, List<ParsedAvcDenial>, List<String>> {
        val avcAllRes = runner.execRoot(
            "(dmesg 2>/dev/null | sed 's/^/[dmesg] /'; logcat -d -b all 2>/dev/null | sed 's/^/[logcat] /') | grep -i 'avc:.*denied' | tail -n 250 || true",
            9_000L,
        )
        log.add(
            CollectorExecutionEntry(
                collectorId = "selinux_avc_all_denials",
                status = if (avcAllRes.isSuccess) "VERIFIED" else "PARTIAL",
                commandOrSource = "dmesg + logcat -b all (all avc: denied)",
                durationMs = avcAllRes.durationMs,
                exitCode = avcAllRes.exitCode,
                note = null,
            )
        )

        val allLines = avcAllRes.stdout.lines().map { it.trim() }.filter { it.isNotBlank() }
        val parsed = allLines.mapNotNull { parseAvcDenialLine(it) }

        val ctxRes = runner.execRoot(
            "grep -rnE 'fingerprint|fod|hbm|goodix|fpc|persist|IFingerprintOptical|udfps|xiaomi_touch' " +
                "/vendor/etc/selinux /system_ext/etc/selinux /product/etc/selinux /system/etc/selinux /odm/etc/selinux 2>/dev/null | head -n 90 || true",
            6_000L,
        )
        val contextMatches = ctxRes.stdout.lines().map { it.trim() }.filter { it.isNotBlank() }

        return Triple(allLines, parsed, contextMatches)
    }

    companion object {
        // Note: Android ICU4C Regex rejects unescaped '}' or ']' literals — keep all delimiters escaped.
        private val AVC_PERMS_REGEX by lazy { Regex("""avc:\s+denied\s+\{\s*([^\}]+)\s*\}""") }
        private val AVC_COMM_REGEX by lazy { Regex("""\bcomm="([^"]+)"""") }
        private val AVC_NAME_REGEX by lazy { Regex("""\bname="([^"]+)"""") }
        private val AVC_DEV_REGEX by lazy { Regex("""\bdev="([^"]+)"""") }
        private val AVC_PID_REGEX by lazy { Regex("""\bpid=(\d+)""") }
        private val AVC_SCTX_REGEX by lazy { Regex("""\bscontext=(\S+)""") }
        private val AVC_TCTX_REGEX by lazy { Regex("""\btcontext=(\S+)""") }
        private val AVC_TCLASS_REGEX by lazy { Regex("""\btclass=(\S+)""") }
        private val AVC_PERM_MODE_REGEX by lazy { Regex("""\bpermissive=(\d+)""") }

        fun parseAvcDenialLine(line: String): ParsedAvcDenial? {
            val permMatch = runCatching { AVC_PERMS_REGEX.find(line) }.getOrNull() ?: return null
            val sctx = AVC_SCTX_REGEX.find(line)?.groupValues?.get(1) ?: return null
            val tctx = AVC_TCTX_REGEX.find(line)?.groupValues?.get(1) ?: return null
            val tclass = AVC_TCLASS_REGEX.find(line)?.groupValues?.get(1) ?: return null

            val buffer = when {
                line.startsWith("[dmesg]") -> "dmesg"
                line.startsWith("[logcat]") -> "logcat"
                else -> "unknown"
            }
            val cleanRaw = line.removePrefix("[dmesg] ").removePrefix("[logcat] ").trim()
            val perms = permMatch.groupValues[1].trim().split(Regex("\\s+")).filter { it.isNotBlank() }
            val comm = AVC_COMM_REGEX.find(cleanRaw)?.groupValues?.get(1)
            val name = AVC_NAME_REGEX.find(cleanRaw)?.groupValues?.get(1)
            val dev = AVC_DEV_REGEX.find(cleanRaw)?.groupValues?.get(1)
            val pid = AVC_PID_REGEX.find(cleanRaw)?.groupValues?.get(1)
            val permissive = AVC_PERM_MODE_REGEX.find(cleanRaw)?.groupValues?.get(1) == "1"

            val l = cleanRaw.lowercase()
            val critical = l.contains("fingerprint") ||
                l.contains("biometric") ||
                l.contains("fod") ||
                l.contains("udfps") ||
                l.contains("goodix") ||
                l.contains("fpc") ||
                l.contains("qsee") ||
                l.contains("tee") ||
                l.contains("persist") ||
                l.contains("hbm") ||
                l.contains("display") ||
                l.contains("composer") ||
                l.contains("systemui") ||
                l.contains("ifingerprint")

            return ParsedAvcDenial(
                rawLine = cleanRaw.take(360),
                sourceBuffer = buffer,
                comm = comm,
                pid = pid,
                scontext = sctx,
                tcontext = tctx,
                tclass = tclass,
                permissions = perms,
                targetName = name,
                dev = dev,
                permissive = permissive,
                isFodTeeDisplayCritical = critical,
            )
        }

        suspend fun inspectApkArscKeys(
            apkPath: String,
            runner: CommandRunner? = null,
        ): List<String> {
            val file = File(apkPath)
            if (file.exists() && file.canRead()) {
                val direct = inspectLocalApkArscKeys(file)
                if (direct.isNotEmpty()) return direct
            }
            if (runner == null) return emptyList()
            val directArsc = runner.readApkEntryBytesRoot(apkPath, "resources.arsc", maxBytes = 2_000_000)
            if (directArsc != null && directArsc.isNotEmpty()) {
                val keys = extractFodKeysFromBuffer(directArsc)
                if (keys.isNotEmpty()) return keys
            }
            val apkBytes = runner.readFileBytesRoot(apkPath, maxBytes = 6 * 1024 * 1024) ?: return emptyList()
            return runCatching {
                java.util.zip.ZipInputStream(java.io.ByteArrayInputStream(apkBytes)).use { zis ->
                    var entry = zis.nextEntry
                    while (entry != null) {
                        if (entry.name == "resources.arsc") {
                            val bytes = readBoundedBytes(zis, 1_500_000)
                            return@use extractFodKeysFromBuffer(bytes)
                        }
                        entry = zis.nextEntry
                    }
                    emptyList()
                }
            }.getOrDefault(emptyList())
        }

        fun inspectLocalApkArscKeys(file: File): List<String> {
            if (!file.exists() || !file.canRead()) return emptyList()
            return runCatching {
                ZipFile(file).use { zip ->
                    val arscEntry = zip.getEntry("resources.arsc") ?: return@use emptyList()
                    val bytes = zip.getInputStream(arscEntry).use { ins -> readBoundedBytes(ins, 1_500_000) }
                    extractFodKeysFromBuffer(bytes)
                }
            }.getOrDefault(emptyList())
        }

        private fun readBoundedBytes(ins: java.io.InputStream, maxBytes: Int): ByteArray {
            val out = ByteArrayOutputStream()
            val buf = ByteArray(16 * 1024)
            var total = 0
            while (total < maxBytes) {
                val read = ins.read(buf, 0, minOf(buf.size, maxBytes - total))
                if (read <= 0) break
                out.write(buf, 0, read)
                total += read
            }
            return out.toByteArray()
        }

        fun extractFodKeysFromBuffer(bytes: ByteArray): List<String> {
            val hits = linkedSetOf<String>()
            val sb = StringBuilder(96)
            fun flush() {
                if (sb.length >= 6) {
                    val s = sb.toString()
                    val sl = s.lowercase()
                    if (sl.contains("udfps") || sl.contains("fod") || sl.contains("hbm") ||
                        sl.contains("illumination") || sl.contains("sensor_location") ||
                        sl.contains("sensor_props") || sl.contains("dozealwayson") ||
                        sl.contains("fingerprint")
                    ) {
                        if (hits.size < 45) hits.add(s.take(140))
                    }
                }
                sb.clear()
            }
            for (b in bytes) {
                val c = b.toInt() and 0xFF
                if (c in 0x20..0x7E && c != '"'.code && c != '\''.code) {
                    if (sb.length < 160) sb.append(c.toChar())
                } else {
                    flush()
                }
            }
            flush()
            return hits.toList()
        }
    }
}
