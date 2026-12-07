package com.example.fod.collector

import com.example.fod.elf.ElfParser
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
            \( -iname '*fingerprint*' -o -iname '*biometric*' -o -iname '*fod*' -o -iname '*udfps*' -o -iname '*goodix*' -o -iname '*fpc*' -o -iname '*silead*' -o -iname '*focal*' -o -iname '*egis*' -o -iname '*qfp*' -o -iname '*qsee*' -o -iname '*tee*' \) 2>/dev/null | head -n 160 || true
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

        // Snapshot available library directories once to resolve DT_NEEDED quickly offline
        val libIndexRes = runner.execRoot(
            "ls -1 /vendor/lib64 /vendor/lib64/hw /vendor/lib /vendor/lib/hw /system_ext/lib64 /system/lib64 /system/lib /apex/*/lib64 2>/dev/null || true",
            8_000L,
        )
        val indexedLibDirs = parseLsMultiDir(libIndexRes.stdout)

        for (p in paths) {
            val meta = inspectFileMetadata(runner, p)
            if (p.endsWith(".so")) libraries.add(meta) else binaries.add(meta)
        }

        // Prioritize fingerprint/biometrics/fod HAL binaries and vendor libs for deep ELF parsing
        val prioritizedForElf = paths
            .filter { p ->
                val l = p.lowercase()
                (l.contains("fingerprint") || l.contains("biometrics") || l.contains("fod") || l.contains("goodix") || l.contains("fpc") || l.contains("silead") || l.contains("egis") || l.contains("qfp")) &&
                    (l.endsWith(".so") || l.contains("/bin/"))
            }
            .take(20)

        val elfAudits = mutableListOf<ElfBinaryAudit>()
        val missingDepsSummary = mutableListOf<MissingElfDependency>()

        for (targetPath in prioritizedForElf) {
            val bytes = runner.readFileBytesRoot(targetPath, maxBytes = 4 * 1024 * 1024)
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
            val is64 = parsed.elfClass == "ELF64"
            val searchDirs = if (is64) {
                listOf("/vendor/lib64", "/vendor/lib64/hw", "/system_ext/lib64", "/system/lib64", "/apex/com.android.vndk.v33/lib64", "/apex/com.android.vndk.v34/lib64")
            } else {
                listOf("/vendor/lib", "/vendor/lib/hw", "/system/lib")
            }

            val resolved = linkedMapOf<String, String>()
            val missing = mutableListOf<String>()
            val crossWarnings = mutableListOf<String>()
            val isVendorBinary = targetPath.startsWith("/vendor") || targetPath.startsWith("/odm")

            for (dep in parsed.dtNeeded) {
                val foundDir = indexedLibDirs.entries.firstOrNull { (_, files) -> dep in files }?.key
                    ?: findWithRootTest(runner, searchDirs, dep)
                if (foundDir != null) {
                    val fullDep = "$foundDir/$dep"
                    resolved[dep] = fullDep
                    if (isVendorBinary && fullDep.startsWith("/system/lib") && !dep.startsWith("libc") && !dep.startsWith("libdl") && !dep.startsWith("libm") && !dep.startsWith("liblog")) {
                        crossWarnings.add("Binaire vendor lié vers $fullDep (risque de barrière linker VNDK sur GSI)")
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
                )
            )
        }

        return NativeBinariesAndElfAudit(
            discoveredBinaries = binaries,
            discoveredLibraries = libraries,
            elfAudits = elfAudits,
            missingDependenciesSummary = missingDepsSummary,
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
            "(dmesg 2>/dev/null; logcat -d -b all 2>/dev/null) | grep -i 'avc:.*denied' | grep -iE 'fingerprint|biometric|fod|udfps|goodix|fpc|sysfs|display|hbm|tee|qsee|hal' | tail -n 100 || true",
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

        return SelinuxAndPermissionsInventory(
            selinuxEnforceMode = enforceRes.stdout.trim().ifBlank { "unknown" },
            avcDenialsMatched = avcRes.stdout.lines().map { it.trim() }.filter { it.isNotBlank() },
            sysfsAndDevLabels = devMeta,
            privappPermissionsMatched = privAppRes.stdout.lines().map { it.trim() }.filter { it.isNotBlank() },
            hardwarePermissionsXml = hwPermRes.stdout.lines().map { it.trim() }.filter { it.isNotBlank() },
        )
    }

    private suspend fun inspectFileMetadata(runner: CommandRunner, path: String): FileMetadataEntry {
        val q = SuCommandRunner.shellQuote(path)
        val res = runner.execRoot("ls -ldZ $q 2>/dev/null", 2_500L)
        val out = res.stdout.trim()
        val parts = out.split(Regex("\\s+"))
        val symlink = if (out.contains("->")) out.substringAfter("->").trim() else null
        return FileMetadataEntry(
            path = path,
            partition = StaticSystemCollector.detectPartition(path),
            sizeBytes = parts.firstOrNull { it.length > 1 && it.all(Char::isDigit) }?.toLongOrNull(),
            permissions = parts.firstOrNull(),
            selinuxLabel = parts.firstOrNull { it.contains("u:") },
            symlinkTarget = symlink,
        )
    }

    private suspend fun findWithRootTest(runner: CommandRunner, dirs: List<String>, libName: String): String? {
        for (d in dirs) {
            val candidate = "$d/$libName"
            val check = runner.execRoot("[ -e ${SuCommandRunner.shellQuote(candidate)} ] && echo OK", 1_500L)
            if (check.stdout.contains("OK")) return d
        }
        return null
    }

    companion object {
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
