package com.example.fod.collector

import com.example.fod.elf.ElfParser
import com.example.fod.model.BinaryStringAudit
import com.example.fod.model.CollectorExecutionEntry
import com.example.fod.model.ElfBinaryAudit
import com.example.fod.model.FileMetadataEntry
import com.example.fod.model.MissingElfDependency
import com.example.fod.model.NativeBinariesAndElfAudit
import com.example.fod.model.SelinuxAndPermissionsInventory
import com.example.fod.root.CommandRunner
import com.example.fod.root.SuCommandRunner

class ElfAndVintfCollector {

    suspend fun collectNativeBinariesAndElf(
        runner: CommandRunner,
        log: MutableList<CollectorExecutionEntry>,
    ): NativeBinariesAndElfAudit {
        val findCmd = """
            find /vendor/bin /vendor/lib /vendor/lib64 /odm/bin /odm/lib /odm/lib64 /system_ext/bin /system_ext/lib64 /system/bin /system/lib64 /apex -maxdepth 4 \
            \( -iname '*fingerprint*' -o -iname '*biometric*' -o -iname '*fod*' -o -iname '*udfps*' -o -iname '*goodix*' -o -iname '*fpc*' -o -iname '*silead*' -o -iname '*focal*' -o -iname '*egis*' -o -iname '*qfp*' -o -iname '*qsee*' -o -iname '*tee*' \) 2>/dev/null | head -n 120 || true
        """.trimIndent()
        val t0 = System.currentTimeMillis()
        val findRes = runner.execRoot(findCmd, 10_000L)
        log.add(
            CollectorExecutionEntry(
                collectorId = "find_native_fod_binaries",
                status = if (findRes.isSuccess && findRes.stdout.isNotBlank()) "VERIFIED" else "PARTIAL",
                commandOrSource = "find /vendor /odm /system_ext /system /apex (biometric/fod/tee)",
                durationMs = System.currentTimeMillis() - t0,
                exitCode = findRes.exitCode,
                note = findRes.stderr.takeIf { it.isNotBlank() }?.take(200),
            )
        )

        val paths = findRes.stdout.lines().map { it.trim() }.filter { it.isNotBlank() }.distinct()
        val binaries = mutableListOf<FileMetadataEntry>()
        val libraries = mutableListOf<FileMetadataEntry>()

        // Batch metadata inspection in 1 single su invocation (instead of 120+ separate su processes)
        val metaMap = batchInspectFileMetadata(runner, paths)
        for (p in paths) {
            val meta = metaMap[p] ?: FileMetadataEntry(
                path = p,
                partition = StaticSystemCollector.detectPartition(p),
                sizeBytes = null,
                permissions = null,
                selinuxLabel = null,
                symlinkTarget = null,
            )
            if (p.endsWith(".so")) libraries.add(meta) else binaries.add(meta)
        }

        // Pre-index all .so libraries across partitions in ONE find command to avoid per-dep su calls
        val libIndexRes = runner.execRoot(
            "find /vendor/lib /vendor/lib64 /odm/lib /odm/lib64 /system_ext/lib64 /system/lib /system/lib64 /apex -maxdepth 3 -name '*.so' 2>/dev/null || true",
            10_000L,
        )
        val indexedSoByName = parseSoPathIndex(libIndexRes.stdout)

        val prioritizedForElf = paths
            .filter { p ->
                val l = p.lowercase()
                (l.contains("fingerprint") || l.contains("biometrics") || l.contains("fod") || l.contains("udfps") || l.contains("goodix") || l.contains("fpc") || l.contains("silead") || l.contains("egis") || l.contains("qfp")) &&
                    (l.endsWith(".so") || l.contains("/bin/"))
            }
            .sortedWith(
                compareByDescending<String> { isKeyFodBinary(it) }
                    .thenByDescending { it.contains("/vendor/") }
                    .thenBy { it }
            )
            .take(20)

        val elfAudits = mutableListOf<ElfBinaryAudit>()
        val missingDepsSummary = mutableListOf<MissingElfDependency>()
        val binaryStrings = mutableListOf<BinaryStringAudit>()

        for (targetPath in prioritizedForElf) {
            val bytes = runner.readFileBytesRoot(targetPath, maxBytes = 3 * 1024 * 1024)
            if (bytes == null) {
                elfAudits.add(
                    ElfBinaryAudit(
                        path = targetPath,
                        elfValid = false,
                        elfClass = null,
                        machine = null,
                        soname = null,
                        runpath = null,
                        dtNeeded = emptyList(),
                        resolvedDependencies = emptyMap(),
                        missingDependencies = emptyList(),
                        crossPartitionWarnings = emptyList(),
                        parseError = "Lecture binaire ELF impossible (fichier vide, dossier ou accès refusé)",
                    )
                )
                continue
            }

            val parsed = ElfParser.parse(bytes)

            if (binaryStrings.size < 8 && isKeyFodBinary(targetPath)) {
                val baseStrings = extractFodBinaryStrings(targetPath, bytes)
                binaryStrings.add(
                    baseStrings.copy(elfDynsymFodSymbols = parsed.dynamicSymbols.take(80))
                )
            }
            val is64 = parsed.elfClass == "ELF64"
            val searchDirs = if (is64) {
                listOf("/vendor/lib64", "/vendor/lib64/hw", "/system_ext/lib64", "/system/lib64", "/apex")
            } else {
                listOf("/vendor/lib", "/vendor/lib/hw", "/system/lib")
            }

            val resolved = linkedMapOf<String, String>()
            val missing = mutableListOf<String>()
            val crossWarnings = mutableListOf<String>()
            val isVendorBinary = targetPath.startsWith("/vendor") || targetPath.startsWith("/odm")

            for (dep in parsed.dtNeeded) {
                val candidates = indexedSoByName[dep].orEmpty()
                val preferred = candidates.firstOrNull { path ->
                    if (is64) path.contains("lib64") else !path.contains("lib64")
                } ?: candidates.firstOrNull()

                if (preferred != null) {
                    resolved[dep] = preferred
                    if (isVendorBinary && preferred.startsWith("/system/lib") && !isLlndkLibrary(dep)) {
                        crossWarnings.add("Binaire vendor lié vers $preferred (risque de barrière linker VNDK sur GSI)")
                    }
                } else {
                    missing.add(dep)
                    missingDepsSummary.add(
                        MissingElfDependency(
                            binaryPath = targetPath,
                            missingLibrary = dep,
                            searchPathsChecked = searchDirs,
                        )
                    )
                }
            }

            elfAudits.add(
                ElfBinaryAudit(
                    path = targetPath,
                    elfValid = parsed.valid,
                    elfClass = parsed.elfClass,
                    machine = parsed.machine,
                    soname = parsed.soname,
                    runpath = parsed.runpath,
                    dtNeeded = parsed.dtNeeded,
                    resolvedDependencies = resolved,
                    missingDependencies = missing,
                    crossPartitionWarnings = crossWarnings,
                    parseError = parsed.error,
                    fodDynamicSymbols = parsed.dynamicSymbols.take(60),
                )
            )
        }

        return NativeBinariesAndElfAudit(
            discoveredBinaries = binaries,
            discoveredLibraries = libraries,
            elfAudits = elfAudits,
            missingDependenciesSummary = missingDepsSummary,
            vendorFodBinaryStrings = binaryStrings,
        )
    }

    suspend fun collectSelinuxAndPermissions(
        runner: CommandRunner,
        log: MutableList<CollectorExecutionEntry>,
    ): SelinuxAndPermissionsInventory {
        val enforceRes = runner.execRoot("getenforce 2>/dev/null || echo unknown", 4_000L)
        log.add(
            CollectorExecutionEntry(
                collectorId = "selinux_getenforce",
                status = if (enforceRes.isSuccess) "VERIFIED" else "INACCESSIBLE",
                commandOrSource = "getenforce",
                durationMs = enforceRes.durationMs,
                exitCode = enforceRes.exitCode,
                note = null,
            )
        )

        val avcRes = runner.execRoot(
            "(dmesg 2>/dev/null; logcat -d -b all 2>/dev/null) | grep -i 'avc:.*denied' | grep -iE 'fingerprint|biometric|fod|udfps|goodix|fpc|silead|egis|qfp|sysfs_fod|sysfs_hbm|hbm|tee|qsee|hal_fingerprint|hal_biometric|hal_graphics_composer|systemui|xiaomi-touch' | tail -n 100 || true",
            9_000L,
        )
        log.add(
            CollectorExecutionEntry(
                collectorId = "selinux_avc_denials",
                status = if (avcRes.isSuccess) "VERIFIED" else "PARTIAL",
                commandOrSource = "dmesg + logcat avc: denied filter",
                durationMs = avcRes.durationMs,
                exitCode = avcRes.exitCode,
                note = null,
            )
        )

        val devLabelsRes = runner.execRoot(
            "ls -lZ /dev/qseecom /dev/trusty-ipc-dev0 /dev/goodix_fp* /dev/fpc* /dev/silead* /dev/input/event* 2>/dev/null || true",
            5_000L,
        )
        val devMeta = devLabelsRes.stdout.lines().map { it.trim() }.filter { it.isNotBlank() }.map { line ->
            val parts = line.split(Regex("\\s+"))
            FileMetadataEntry(
                path = parts.lastOrNull() ?: line,
                partition = "dev",
                sizeBytes = null,
                permissions = parts.firstOrNull(),
                selinuxLabel = parts.firstOrNull { it.contains("u:") },
                symlinkTarget = null,
            )
        }

        val privAppRes = runner.execRoot(
            "grep -rnE 'FINGERPRINT|BIOMETRIC|STATUS_BAR|SYSTEMUI|UDFPS' /vendor/etc/permissions /system_ext/etc/permissions /system/etc/permissions /product/etc/permissions 2>/dev/null | head -n 80 || true",
            6_000L,
        )

        val hwPermRes = runner.execRoot(
            "find /vendor/etc/permissions /odm/etc/permissions /system/etc/permissions -iname '*fingerprint*' -o -iname '*biometric*' 2>/dev/null || true",
            5_000L,
        )

        val deepCollector = DeepFodExtensionCollector()
        val (allAvcLines, parsedAvc, ctxMappings) = deepCollector.collectAllAvcAndContexts(runner, log)

        val focusedAvc = avcRes.stdout.lines().map { it.trim() }.filter { it.isNotBlank() }
        val criticalAvcFromAll = parsedAvc
            .filter { it.isFodTeeDisplayCritical }
            .map { it.rawLine }
        val mergedMatchedAvc = (focusedAvc + criticalAvcFromAll).distinct().take(150)

        return SelinuxAndPermissionsInventory(
            selinuxEnforceMode = enforceRes.stdout.trim().ifBlank { "unknown" },
            avcDenialsMatched = mergedMatchedAvc,
            sysfsAndDevLabels = devMeta,
            privappPermissionsMatched = privAppRes.stdout.lines().map { it.trim() }.filter { it.isNotBlank() },
            hardwarePermissionsXml = hwPermRes.stdout.lines().map { it.trim() }.filter { it.isNotBlank() },
            avcDenialsAllCount = allAvcLines.size,
            avcDenialsAllSample = allAvcLines.take(120),
            parsedAvcDenials = parsedAvc.take(160),
            contextMappingsMatched = ctxMappings,
        )
    }

    private suspend fun batchInspectFileMetadata(
        runner: CommandRunner,
        paths: List<String>,
    ): Map<String, FileMetadataEntry> {
        if (paths.isEmpty()) return emptyMap()
        val result = linkedMapOf<String, FileMetadataEntry>()
        for (chunk in paths.chunked(40)) {
            val quotedArgs = chunk.joinToString(" ") { SuCommandRunner.shellQuote(it) }
            val res = runner.execRoot("ls -ldZ $quotedArgs 2>/dev/null || true", 5_000L)
            for (line in res.stdout.lines().map { it.trim() }.filter { it.isNotBlank() }) {
                val symlink = if (line.contains("->")) line.substringAfter("->").trim() else null
                val leftPart = if (line.contains("->")) line.substringBefore("->").trim() else line
                val parts = leftPart.split(Regex("\\s+"))
                val path = parts.lastOrNull() ?: continue
                result[path] = FileMetadataEntry(
                    path = path,
                    partition = StaticSystemCollector.detectPartition(path),
                    sizeBytes = parts.firstOrNull { it.length > 1 && it.all(Char::isDigit) }?.toLongOrNull(),
                    permissions = parts.firstOrNull(),
                    selinuxLabel = parts.firstOrNull { it.contains("u:") },
                    symlinkTarget = symlink,
                )
            }
        }
        return result
    }

    companion object {
        private val LLNDK_ALLOWLIST = setOf(
            "libc.so",
            "libdl.so",
            "libm.so",
            "liblog.so",
            "libz.so",
            "libbinder_ndk.so",
            "libvndksupport.so",
            "libnativewindow.so",
            "libsync.so",
            "libcgrouprc.so",
            "libandroid_net.so",
        )

        fun isLlndkLibrary(libName: String): Boolean {
            return libName in LLNDK_ALLOWLIST ||
                libName.startsWith("libc.") ||
                libName.startsWith("libc++") ||
                libName.startsWith("libclang_rt.")
        }

        fun isKeyFodBinary(path: String): Boolean {
            val l = path.lowercase()
            return l.contains("udfps") || l.contains("fod") ||
                l.contains("biometrics.fingerprint-service") ||
                l.contains("fingerprint.goodix") || l.contains("goodix")
        }

        fun extractFodBinaryStrings(path: String, bytes: ByteArray): BinaryStringAudit {
            val sysfsDev = linkedSetOf<String>()
            val props = linkedSetOf<String>()
            val symbols = linkedSetOf<String>()
            val propRegex = Regex("""^(ro|persist|sys|vendor|debug)\.[a-zA-Z0-9_.\-]{4,80}$""")

            val sb = StringBuilder(128)
            fun flushToken() {
                if (sb.length < 5) {
                    sb.clear()
                    return
                }
                val s = sb.toString()
                sb.clear()
                when {
                    s.startsWith("/sys/") || s.startsWith("/dev/") || s.startsWith("/proc/") -> {
                        if (sysfsDev.size < 40) sysfsDev.add(s.take(180))
                    }
                    propRegex.matches(s) -> {
                        if (props.size < 40) props.add(s)
                    }
                    else -> {
                        val sl = s.lowercase()
                        if (symbols.size < 40 &&
                            (sl.contains("hbm") || sl.contains("fod") || sl.contains("udfps") ||
                                sl.contains("dim") || sl.contains("illumination") || sl.contains("surfaceflinger") ||
                                sl.contains("notify") || sl.contains("fingerdown") || sl.contains("touch"))
                        ) {
                            symbols.add(s.take(160))
                        }
                    }
                }
            }

            for (b in bytes) {
                val c = b.toInt() and 0xFF
                if (c in 0x20..0x7E) {
                    if (sb.length < 220) sb.append(c.toChar())
                } else {
                    flushToken()
                }
            }
            flushToken()

            return BinaryStringAudit(
                binaryPath = path,
                sysfsAndDevPaths = sysfsDev.toList(),
                propertyKeys = props.toList(),
                fodHbmSymbols = symbols.toList(),
            )
        }

        fun parseSoPathIndex(raw: String): Map<String, List<String>> {
            val map = linkedMapOf<String, MutableList<String>>()
            for (line in raw.lines()) {
                val p = line.trim()
                if (p.isEmpty() || !p.endsWith(".so")) continue
                val fileName = p.substringAfterLast('/')
                map.getOrPut(fileName) { mutableListOf() }.add(p)
            }
            return map
        }

        fun parseLsMultiDir(raw: String): Map<String, Set<String>> {
            val map = linkedMapOf<String, MutableSet<String>>()
            var currentDir = ""
            for (line in raw.lines()) {
                val trimmed = line.trim()
                if (trimmed.isEmpty()) continue
                if (trimmed.endsWith(":")) {
                    currentDir = trimmed.removeSuffix(":")
                    map.putIfAbsent(currentDir, mutableSetOf())
                } else if (currentDir.isNotEmpty()) {
                    map[currentDir]?.add(trimmed)
                }
            }
            return map
        }
    }
}
