package com.example.fod.collector

import android.content.Context
import android.content.pm.PackageManager
import android.hardware.display.DisplayManager
import android.os.Build
import android.util.DisplayMetrics
import android.view.Display
import androidx.core.hardware.fingerprint.FingerprintManagerCompat
import com.example.fod.model.AidlServiceEntry
import com.example.fod.model.AnalysisMetadata
import com.example.fod.model.CollectorExecutionEntry
import com.example.fod.model.ConfigFileExcerpt
import com.example.fod.model.DisplayHbmPowerAndAodInventory
import com.example.fod.model.HalInterfaceEntry
import com.example.fod.model.HalProcessRuntimeDetail
import com.example.fod.model.HalVintfAndBinderInventory
import com.example.fod.model.PackageEntry
import com.example.fod.model.PackagesOverlaysAndInitRc
import com.example.fod.model.ProcessEntry
import com.example.fod.model.SysfsNodeSnapshot
import com.example.fod.model.SystemPropertiesInventory
import com.example.fod.model.UdfpsAndSensorConfig
import com.example.fod.model.UdfpsLocationEntry
import com.example.fod.model.VintfFileContent
import com.example.fod.root.CommandResult
import com.example.fod.root.CommandRunner
import com.example.fod.root.RootCheckResult
import com.example.fod.root.SuCommandRunner

data class StaticAuditSnapshot(
    val metadata: AnalysisMetadata,
    val systemProperties: SystemPropertiesInventory,
    val udfpsAndSensor: UdfpsAndSensorConfig,
    val halVintfBinder: HalVintfAndBinderInventory,
    val nativeBinariesElf: com.example.fod.model.NativeBinariesAndElfAudit,
    val packagesOverlaysInit: PackagesOverlaysAndInitRc,
    val selinuxPermissions: com.example.fod.model.SelinuxAndPermissionsInventory,
    val displayHbmPowerAod: DisplayHbmPowerAndAodInventory,
    val discoveredHbmNodePaths: List<String>,
    val hbmBaselines: Map<String, String>,
    val dmesgBaseline: String,
    val collectorLog: List<CollectorExecutionEntry>,
    val proprietaryExtensionAudit: com.example.fod.model.ProprietaryExtensionAudit? = null,
    val teeDetailedAudit: com.example.fod.model.TeeDetailedAudit? = null,
)

class StaticSystemCollector(
    private val context: Context,
    private val runner: CommandRunner,
    private val elfAndVintfCollector: ElfAndVintfCollector,
    private val deepCollector: DeepFodExtensionCollector = DeepFodExtensionCollector(),
) {
    suspend fun collectAll(
        rootCheck: RootCheckResult,
        onProgress: (stepName: String, progress: Float) -> Unit,
    ): StaticAuditSnapshot {
        val log = mutableListOf<CollectorExecutionEntry>()
        val startMs = System.currentTimeMillis()

        onProgress("Lecture des propriétés système & détection GSI…", 0.10f)
        val propsResult = runTracked(log, "getprop_all", "getprop") {
            runner.execRoot("getprop", 8_000L)
        }
        val allProps = parseGetprop(propsResult.stdout)
        val metadata = buildMetadata(rootCheck, allProps, startMs)
        val propInventory = categorizeProperties(allProps)

        onProgress("Analyse UDFPS, BiometricService & FingerprintService…", 0.24f)
        val udfpsConfig = collectUdfpsAndSensor(log, allProps)

        onProgress("Inspection HAL HIDL/AIDL, VINTF & Binder…", 0.38f)
        val halVintf = collectHalVintfAndBinder(log)

        onProgress("Audit binaire ELF & dépendances constructeur…", 0.52f)
        val elfAudit = elfAndVintfCollector.collectNativeBinariesAndElf(runner, log)

        onProgress("Analyse APK, overlays RRO, XML & init.rc…", 0.65f)
        val pkgOverlaysInit = collectPackagesOverlaysAndInit(log)

        onProgress("Audit extensions propriétaires & RRO FOD…", 0.75f)
        val proprietaryExtAudit = deepCollector.collectProprietaryExtensions(
            runner = runner,
            log = log,
            allProps = allProps,
            packages = pkgOverlaysInit.biometricRelatedPackages,
            overlayLines = pkgOverlaysInit.overlayListMatched,
            halInterfaces = halVintf.hidlInterfaces.map { it.interfaceName },
            aidlServices = halVintf.aidlServices.map { it.serviceName },
        )

        onProgress("Inspection SELinux, TEE & /mnt/vendor/persist…", 0.85f)
        val selinuxPerms = elfAndVintfCollector.collectSelinuxAndPermissions(runner, log)
        val teeAudit = deepCollector.collectTeeDetailedAudit(
            runner = runner,
            log = log,
            allProcesses = halVintf.biometricAndDisplayProcesses,
        )

        onProgress("Cartographie Display HAL, HBM, Power, AOD & Doze…", 0.95f)
        val extraSysfsFromPropsAndElf = buildList {
            allProps.entries.filter { (k, v) ->
                val kl = k.lowercase()
                v.trim().startsWith("/sys/") && (kl.contains("hbm") || kl.contains("fod") || kl.contains("udfps") || kl.contains("backlight"))
            }.forEach { add(it.value.trim()) }
            elfAudit.vendorFodBinaryStrings.flatMap { it.sysfsAndDevPaths }
                .filter { it.startsWith("/sys/") }
                .forEach { add(it) }
        }.distinct()
        val (displayHbm, hbmPaths, hbmBaselines) = collectDisplayHbmPowerAod(log, extraSysfsFromPropsAndElf)

        val dmesgPre = runTracked(log, "dmesg_baseline", "dmesg -T || dmesg") {
            runner.execRoot("dmesg -T 2>/dev/null | tail -n 300 || dmesg 2>/dev/null | tail -n 300", 6_000L)
        }

        val totalDuration = (System.currentTimeMillis() - startMs).coerceAtLeast(1L)
        return StaticAuditSnapshot(
            metadata = metadata.copy(analysisDurationMs = totalDuration),
            systemProperties = propInventory,
            udfpsAndSensor = udfpsConfig,
            halVintfBinder = halVintf,
            nativeBinariesElf = elfAudit,
            packagesOverlaysInit = pkgOverlaysInit,
            selinuxPermissions = selinuxPerms,
            displayHbmPowerAod = displayHbm,
            discoveredHbmNodePaths = hbmPaths,
            hbmBaselines = hbmBaselines,
            dmesgBaseline = dmesgPre.stdout,
            collectorLog = log,
            proprietaryExtensionAudit = proprietaryExtAudit,
            teeDetailedAudit = teeAudit,
        )
    }

    private fun buildMetadata(
        rootCheck: RootCheckResult,
        props: Map<String, String>,
        startMs: Long,
    ): AnalysisMetadata {
        val pkgInfo = runCatching {
            context.packageManager.getPackageInfo(context.packageName, 0)
        }.getOrNull()
        val versionName = pkgInfo?.versionName ?: "1.0"
        val versionCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            pkgInfo?.longVersionCode ?: 1L
        } else {
            @Suppress("DEPRECATION")
            (pkgInfo?.versionCode ?: 1).toLong()
        }

        val sysFp = props["ro.system.build.fingerprint"] ?: Build.FINGERPRINT
        val vendorFp = props["ro.vendor.build.fingerprint"]
        val sysName = (props["ro.product.system.name"] ?: "").lowercase()
        val sysModel = (props["ro.product.system.model"] ?: "").lowercase()
        val gsiIndicators = mutableListOf<String>()
        if (sysName.contains("gsi") || sysName.contains("treble") || sysName.contains("aosp")) {
            gsiIndicators.add("ro.product.system.name=$sysName")
        }
        if (sysModel.contains("gsi") || sysModel.contains("treble")) {
            gsiIndicators.add("ro.product.system.model=$sysModel")
        }
        if (!vendorFp.isNullOrBlank() && vendorFp != sysFp) {
            gsiIndicators.add("system_vendor_fingerprint_mismatch")
        }
        if (props.keys.any { it.startsWith("persist.sys.phh.") || it.startsWith("ro.phh.") }) {
            gsiIndicators.add("phh_treble_properties_present")
        }

        return AnalysisMetadata(
            generatedAtIso = SuCommandRunner.isoNow(),
            analysisDurationMs = System.currentTimeMillis() - startMs,
            appVersionName = versionName,
            appVersionCode = versionCode,
            rootGranted = rootCheck.granted,
            rootIdOutput = rootCheck.idOutput,
            suBinaryPath = rootCheck.suPath,
            deviceManufacturer = Build.MANUFACTURER,
            deviceModel = Build.MODEL,
            deviceCodename = Build.DEVICE,
            socPlatform = props["ro.board.platform"] ?: props["ro.hardware"] ?: Build.HARDWARE,
            androidRelease = Build.VERSION.RELEASE ?: "unknown",
            androidSdk = Build.VERSION.SDK_INT,
            securityPatch = Build.VERSION.SECURITY_PATCH,
            buildFingerprint = sysFp,
            vendorBuildFingerprint = vendorFp,
            kernelVersion = props["ro.kernel.version"] ?: System.getProperty("os.version") ?: "unknown",
            supportedAbis = Build.SUPPORTED_ABIS.toList(),
            isGsiDetected = gsiIndicators.isNotEmpty(),
            gsiIndicators = gsiIndicators,
            trebleEnabled = props["ro.treble.enabled"]?.equals("true", ignoreCase = true) == true,
            vndkVersion = props["ro.vndk.version"],
        )
    }

    private fun categorizeProperties(allProps: Map<String, String>): SystemPropertiesInventory {
        val biometric = sortedMapOf<String, String>()
        val fingerprint = sortedMapOf<String, String>()
        val fodUdfps = sortedMapOf<String, String>()
        val displayHbm = sortedMapOf<String, String>()
        val aodDoze = sortedMapOf<String, String>()
        val vendorTreble = sortedMapOf<String, String>()
        val tee = sortedMapOf<String, String>()

        var matched = 0
        for ((k, v) in allProps) {
            val kl = k.lowercase()
            var any = false
            if (kl.contains("biometric")) { biometric[k] = v; any = true }
            if (kl.contains("fingerprint") || kl.contains("fp.") || kl.contains(".fp") || kl.contains("fps_hal")) { fingerprint[k] = v; any = true }
            if (kl.contains("fod") || kl.contains("udfps") || kl.contains("optical") || kl.contains("ultrasonic") || kl.contains("goodix") || kl.contains("fpc") || kl.contains("silead")) {
                fodUdfps[k] = v; any = true
            }
            if (kl.contains("hbm") || kl.contains("display") || kl.contains("brightness") || kl.contains("sf.") || kl.contains("surfaceflinger") || kl.contains("oled") || kl.contains("panel")) {
                displayHbm[k] = v; any = true
            }
            if (kl.contains("aod") || kl.contains("doze") || kl.contains("ambient")) {
                aodDoze[k] = v; any = true
            }
            if (kl.contains("treble") || kl.contains("vndk") || kl.contains("phh") || kl.contains("gsi") || kl.contains("ro.vendor.") || kl.contains("ro.product.vendor")) {
                vendorTreble[k] = v; any = true
            }
            if (kl.contains("tee") || kl.contains("trusty") || kl.contains("qsee") || kl.contains("keymaster") || kl.contains("gatekeeper") || kl.contains("weaver")) {
                tee[k] = v; any = true
            }
            if (any) matched++
        }
        return SystemPropertiesInventory(
            biometricProps = biometric,
            fingerprintProps = fingerprint,
            fodUdfpsProps = fodUdfps,
            displayHbmProps = displayHbm,
            aodDozeProps = aodDoze,
            vendorTrebleProps = vendorTreble,
            teeProps = tee,
            matchedRawCount = matched,
        )
    }

    private suspend fun collectUdfpsAndSensor(
        log: MutableList<CollectorExecutionEntry>,
        allProps: Map<String, String>,
    ): UdfpsAndSensorConfig {
        val pm = context.packageManager
        val hasFpFeature = runCatching { pm.hasSystemFeature(PackageManager.FEATURE_FINGERPRINT) }.getOrDefault(false)
        val hasBioFeature = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            runCatching { pm.hasSystemFeature("android.hardware.biometrics.face") || hasFpFeature }.getOrDefault(hasFpFeature)
        } else {
            hasFpFeature
        }
        @Suppress("DEPRECATION")
        val fpCompat = runCatching {
            val mgr = FingerprintManagerCompat.from(context)
            "hardwareDetected=${mgr.isHardwareDetected}, hasEnrolled=${mgr.hasEnrolledFingerprints()}"
        }.getOrElse { "unavailable:${it.message}" }

        val dumpsysFp = runTracked(log, "dumpsys_fingerprint", "dumpsys fingerprint") {
            runner.execRoot("dumpsys fingerprint 2>/dev/null", 8_000L)
        }
        val dumpsysBio = runTracked(log, "dumpsys_biometric", "dumpsys biometric") {
            runner.execRoot("dumpsys biometric 2>/dev/null", 8_000L)
        }
        val sysUiServiceRes = runTracked(
            log,
            "dumpsys_systemui_service",
            "dumpsys activity service com.android.systemui/.SystemUIService",
        ) {
            runner.execRoot(
                "(dumpsys activity service com.android.systemui/.SystemUIService 2>/dev/null || dumpsys activity service com.android.systemui 2>/dev/null) | grep -iE 'udfps|fod|authcontroller|hbm|biometric|bouncer|sensorlocation|fingerprint' -C 1 | head -n 140 || true",
                7_000L,
            )
        }
        val overlayDumpSysUi = runTracked(log, "overlay_dump_systemui", "cmd overlay dump com.android.systemui") {
            runner.execRoot("cmd overlay dump com.android.systemui 2>/dev/null | head -n 400", 6_000L)
        }
        val overlayDumpFw = runTracked(log, "overlay_dump_android", "cmd overlay dump android") {
            runner.execRoot("cmd overlay dump android 2>/dev/null | head -n 400", 6_000L)
        }

        val combined = dumpsysFp.stdout + "\n" + dumpsysBio.stdout + "\n" + sysUiServiceRes.stdout
        val locations = parseUdfpsLocations(combined, allProps)

        val fwConfigs = linkedMapOf<String, String>()
        fwConfigs.putAll(readAppUdfpsResources("android"))
        fwConfigs.putAll(extractUdfpsKeyLines(overlayDumpFw.stdout))

        val sysUiConfigs = linkedMapOf<String, String>()
        sysUiConfigs.putAll(readAppUdfpsResources("com.android.systemui"))
        sysUiConfigs.putAll(extractUdfpsKeyLines(overlayDumpSysUi.stdout))

        val propUdfpsSignal = allProps.entries
            .filter { (k, _) ->
                val kl = k.lowercase()
                kl.contains("udfps") || kl.contains("fod") || kl.contains("fingerprint") || kl.contains("fp.")
            }
            .joinToString("\n") { "${it.key}=${it.value}" }

        val lower = (combined + "\n" + propUdfpsSignal + "\n" + sysUiConfigs.values.joinToString("\n")).lowercase()
        val sensorType = when {
            lower.contains("udfps_optical") || lower.contains("optical") -> "UDFPS_OPTICAL"
            lower.contains("udfps_ultrasonic") || lower.contains("ultrasonic") -> "UDFPS_ULTRASONIC"
            lower.contains("udfps") || lower.contains("fod") || locations.isNotEmpty() -> "UDFPS_GENERIC"
            lower.contains("power_button") || lower.contains("side") -> "SIDE_CAPACITIVE"
            lower.contains("rear") -> "REAR_CAPACITIVE"
            hasFpFeature -> "UNKNOWN_FINGERPRINT"
            else -> "NONE_DETECTED"
        }

        return UdfpsAndSensorConfig(
            biometricManagerStatus = fpCompat,
            hasFingerprintFeature = hasFpFeature,
            hasBiometricsFeature = hasBioFeature,
            sensorTypeInferred = sensorType,
            udfpsSensorLocations = locations,
            frameworkResUdfpsConfigs = fwConfigs,
            systemUiUdfpsConfigs = sysUiConfigs,
            dumpsysFingerprintRaw = dumpsysFp.stdout.take(30_000),
            dumpsysBiometricRaw = dumpsysBio.stdout.take(30_000),
            systemUiServiceDumpExcerpt = sysUiServiceRes.stdout.take(14_000),
        )
    }

    private fun readAppUdfpsResources(targetPackage: String): Map<String, String> {
        val out = linkedMapOf<String, String>()
        val res = runCatching { context.packageManager.getResourcesForApplication(targetPackage) }.getOrNull()
            ?: return out
        val resourceSpecs = listOf(
            "config_udfps_sensor_location" to "array",
            "config_udfps_sensor_props" to "array",
            "config_fingerprintSensorLocation" to "array",
            "config_udfpsVendorCode" to "integer",
            "config_udfps_illumination_transition_ms" to "integer",
            "config_udfps_hbm_type" to "integer",
            "config_udfpsHbmType" to "integer",
            "config_biometricFrrNotificationEnabled" to "bool",
            "config_udfps_touch_detection" to "bool",
            "config_supportsUdfps" to "bool",
            "config_is_powerbutton_fps" to "bool",
            "config_display_fod" to "bool",
            "config_udfps_framework_dimming" to "bool",
            "config_udfps_dimming_brightness_alpha_array" to "array",
            "config_fod_sensor_location" to "array",
            "config_dozeAlwaysOnDisplayAvailable" to "bool",
            "config_dozeSupportsAodWallpaper" to "bool",
            "udfps_sensor_location" to "array",
            "udfps_padding" to "dimen",
            "physical_fingerprint_sensor_center_screen_location_y" to "dimen",
            "config_udfpsIconColor" to "color",
            "config_udfpsColor" to "color",
            "config_biometric_udfps_enrollment_progress" to "bool",
        )
        for ((name, defType) in resourceSpecs) {
            val id = runCatching { res.getIdentifier(name, defType, targetPackage) }.getOrDefault(0)
            if (id != 0) {
                val value = runCatching {
                    when (defType) {
                        "bool" -> res.getBoolean(id).toString()
                        "integer" -> res.getInteger(id).toString()
                        "dimen" -> "${res.getDimension(id)}px"
                        "color" -> "#${Integer.toHexString(res.getColor(id, null))}"
                        "array" -> res.getIntArray(id).joinToString(",")
                            .ifBlank { res.getStringArray(id).joinToString(",") }
                        else -> res.getString(id)
                    }
                }.getOrNull()
                if (!value.isNullOrBlank()) {
                    out["res:$targetPackage:$defType/$name"] = value
                }
            }
        }
        return out
    }

    private suspend fun collectHalVintfAndBinder(log: MutableList<CollectorExecutionEntry>): HalVintfAndBinderInventory {
        val lshalRes = runTracked(log, "lshal_biometric_display", "lshal | grep -iE 'biometrics|fingerprint|display|composer|allocator|mapper|tee|qsee|goodix|fpc'") {
            runner.execRoot("lshal 2>/dev/null | grep -iE 'biometrics|fingerprint|display|composer|allocator|mapper|tee|qsee|goodix|fpc' || true", 8_000L)
        }
        val aidlRes = runTracked(log, "service_list_matched", "service list | grep -iE 'fingerprint|biometric|display|surfaceflinger|power|window|aod|fod'") {
            runner.execRoot("service list 2>/dev/null | grep -iE 'fingerprint|biometric|display|surfaceflinger|power|window|aod|fod' || true", 8_000L)
        }
        val psRes = runTracked(log, "ps_biometric_display", "ps -AZ | grep -iE 'fingerprint|biometric|systemui|surfaceflinger|composer|tee|goodix|fpc|silead|egis|qfp|fod'") {
            runner.execRoot("ps -AZ 2>/dev/null | grep -iE 'fingerprint|biometric|systemui|surfaceflinger|composer|tee|goodix|fpc|silead|egis|qfp|fod' || ps -ef 2>/dev/null | grep -iE 'fingerprint|biometric|systemui|surfaceflinger|composer' || true", 8_000L)
        }

        val vintfFiles = mutableListOf<VintfFileContent>()
        val vintfFind = runTracked(log, "vintf_files_find", "find /vendor/etc/vintf /system_ext/etc/vintf /system/etc/vintf /odm/etc/vintf -type f") {
            runner.execRoot("find /vendor/etc/vintf /system_ext/etc/vintf /system/etc/vintf /odm/etc/vintf -type f 2>/dev/null | head -n 20 || true", 6_000L)
        }
        val vintfPaths = vintfFind.stdout.lines().map { it.trim() }.filter { it.isNotBlank() }.take(16)
        val vintfContents = batchReadFiles(runner, vintfPaths, maxBytesPerFile = 6_000)
        for ((path, content) in vintfContents) {
            val snippets = content.lines()
                .filter { l ->
                    val ll = l.lowercase()
                    ll.contains("fingerprint") || ll.contains("biometrics") || ll.contains("composer") || ll.contains("display") || ll.contains("fod")
                }
                .take(40)
            if (snippets.isNotEmpty() || path.contains("manifest")) {
                vintfFiles.add(
                    VintfFileContent(
                        path = path,
                        partition = detectPartition(path),
                        matchedXmlSnippets = snippets,
                        rawExcerpt = content.take(6_000),
                    )
                )
            }
        }

        val hidlList = lshalRes.stdout.lines().map { it.trim() }.filter { it.isNotBlank() }.map { line ->
            parseLshalLine(line)
        }

        val aidlMatchedLines = aidlRes.stdout.lines().map { it.trim() }.filter { it.isNotBlank() }
        val aidlEntries = aidlMatchedLines.map { line ->
            val svc = line.substringAfter('\t').substringBefore(':').trim().ifBlank { line }
            AidlServiceEntry(serviceName = svc, rawLine = line)
        }

        val processes = psRes.stdout.lines().map { it.trim() }.filter { it.isNotBlank() }.map { line ->
            val parts = line.split(Regex("\\s+"))
            if (parts.size >= 6 && parts[0].contains(":")) {
                ProcessEntry(
                    uid = parts.getOrNull(1) ?: "",
                    pid = parts.getOrNull(2) ?: "",
                    ppid = parts.getOrNull(3) ?: "",
                    selinuxContext = parts.getOrNull(0),
                    processName = parts.last(),
                )
            } else {
                ProcessEntry(
                    uid = parts.getOrNull(0) ?: "",
                    pid = parts.getOrNull(1) ?: "",
                    ppid = parts.getOrNull(2) ?: "",
                    selinuxContext = null,
                    processName = parts.lastOrNull() ?: line,
                )
            }
        }

        val halProcesses = processes.filter { proc ->
            val p = proc.processName.lowercase()
            proc.pid.all(Char::isDigit) && proc.pid.isNotBlank() &&
                !p.contains("fodanalyzer") &&
                (p.contains("fingerprint") || p.contains("biometrics") || p.contains("goodix") ||
                    p.contains("fpc") || p.contains("silead") || p.contains("egis") ||
                    p.contains("qfp") || p.contains("qseecomd") || p.contains("systemui") ||
                    p.contains("surfaceflinger"))
        }.distinctBy { it.pid }.take(6)

        val halRuntimeDetails = collectHalProcessRuntimeDetails(log, halProcesses)

        return HalVintfAndBinderInventory(
            hidlInterfaces = hidlList,
            aidlServices = aidlEntries,
            vintfFiles = vintfFiles,
            biometricAndDisplayProcesses = processes,
            binderServiceListMatched = aidlMatchedLines,
            halProcessMapsAndFds = halRuntimeDetails,
        )
    }

    private suspend fun collectHalProcessRuntimeDetails(
        log: MutableList<CollectorExecutionEntry>,
        halProcesses: List<ProcessEntry>,
    ): List<HalProcessRuntimeDetail> {
        if (halProcesses.isEmpty()) return emptyList()
        val script = halProcesses.joinToString("\n") { proc ->
            val pid = proc.pid
            """
            echo "===HAL_PROC_START:$pid:${proc.processName}==="
            echo "--MAPS--"
            grep -oE '/[^ ]+\.so' /proc/$pid/maps 2>/dev/null | sort -u | head -n 90 || true
            echo "--FD--"
            ls -l /proc/$pid/fd 2>/dev/null | head -n 50 || true
            echo "===HAL_PROC_END==="
            """.trimIndent()
        }
        val res = runTracked(log, "hal_proc_maps_fd", "cat /proc/<fp_hal_pid>/maps & ls -l /proc/<fp_hal_pid>/fd") {
            runner.execRoot(script, 7_000L)
        }
        val details = mutableListOf<HalProcessRuntimeDetail>()
        var currentPid = ""
        var currentName = ""
        var mode = ""
        val maps = mutableListOf<String>()
        val fds = mutableListOf<String>()
        for (line in res.stdout.lines()) {
            when {
                line.startsWith("===HAL_PROC_START:") && line.endsWith("===") -> {
                    val header = line.removePrefix("===HAL_PROC_START:").removeSuffix("===")
                    currentPid = header.substringBefore(':')
                    currentName = header.substringAfter(':', "")
                    mode = ""
                    maps.clear()
                    fds.clear()
                }
                line == "--MAPS--" -> mode = "MAPS"
                line == "--FD--" -> mode = "FD"
                line == "===HAL_PROC_END===" -> {
                    if (currentPid.isNotBlank()) {
                        details.add(
                            HalProcessRuntimeDetail(
                                pid = currentPid,
                                processName = currentName,
                                mappedLibraries = maps.toList(),
                                openFileDescriptors = fds.toList(),
                            )
                        )
                    }
                    currentPid = ""
                }
                line.isNotBlank() && mode == "MAPS" -> maps.add(line.trim())
                line.isNotBlank() && mode == "FD" -> fds.add(line.trim().take(220))
            }
        }
        return details
    }

    private suspend fun collectPackagesOverlaysAndInit(log: MutableList<CollectorExecutionEntry>): PackagesOverlaysAndInitRc {
        val pkgRes = runTracked(log, "pm_packages_biometric", "pm list packages -f | grep -iE 'systemui|biometric|fingerprint|fod|settings|goodix|trust|tee|udfps|xiaomi|overlay'") {
            runner.execRoot("pm list packages -f 2>/dev/null | grep -iE 'systemui|biometric|fingerprint|fod|settings|goodix|trust|tee|udfps|xiaomi|rro_' || true", 8_000L)
        }
        val rawPackages = mutableListOf<PackageEntry>()
        for (line in pkgRes.stdout.lines().map { it.trim() }.filter { it.startsWith("package:") }) {
            val body = line.removePrefix("package:")
            val eqIdx = body.lastIndexOf('=')
            val apkPath = if (eqIdx > 0) body.substring(0, eqIdx) else null
            val pkgName = if (eqIdx > 0) body.substring(eqIdx + 1) else body
            if (pkgName.contains("fodanalyzer", ignoreCase = true)) continue
            rawPackages.add(
                PackageEntry(
                    packageName = pkgName,
                    apkPath = apkPath,
                    versionName = null,
                    versionCode = null,
                    isSystem = apkPath?.let { it.startsWith("/system") || it.startsWith("/vendor") || it.startsWith("/product") || it.startsWith("/system_ext") || it.startsWith("/apex") } == true,
                    isPrivileged = apkPath?.contains("priv-app") == true,
                )
            )
        }
        val packages = rawPackages
            .distinctBy { it.packageName }
            .sortedBy { pkg ->
                val n = pkg.packageName.lowercase()
                val p = (pkg.apkPath ?: "").lowercase()
                when {
                    n == "com.android.systemui" || n == "com.android.settings" -> 0
                    p.contains("/vendor/overlay/") || n.contains("rro_vendor") -> 1
                    n.contains("fod") || n.contains("udfps") || n.contains("xiaomi") || n.contains("goodix") || p.contains("tucana") -> 2
                    p.contains("rro_product") || n.contains("gsi.overlay") || n.contains("treble") -> 3
                    n.contains("fingerprint") || n.contains("biometric") || n.contains("lineagesettings") -> 4
                    else -> 5
                }
            }
            .take(80)

        val overlayRes = runTracked(log, "cmd_overlay_list", "cmd overlay list") {
            runner.execRoot("cmd overlay list 2>/dev/null || true", 6_000L)
        }
        val overlayMatched = overlayRes.stdout.lines()
            .map { it.trim() }
            .filter { l ->
                val ll = l.lowercase()
                ll == "com.android.systemui" ||
                    ll == "com.android.settings" ||
                    ll == "android" ||
                    ll.contains("fod") || ll.contains("udfps") || ll.contains("fingerprint") ||
                    ll.contains("biometric") || ll.contains("systemui") || ll.contains("treble") ||
                    ll.contains("rro_vendor") || ll.contains("rro_product") || ll.contains("gsi.overlay") ||
                    ll.contains("xiaomi") || ll.contains("settings")
            }
            .take(180)

        val xmlFind = runTracked(log, "find_fod_xml", "grep -rilE 'udfps|fod|fingerprint|biometrics' in targeted /etc/ subdirs") {
            runner.execRoot(
                "find /vendor/etc/permissions /vendor/etc/vintf /vendor/etc/display /vendor/etc/fingerprint /odm/etc /system_ext/etc/permissions /system_ext/etc/vintf /product/etc/permissions /system/etc/permissions /system/etc/vintf /system/etc/sysconfig -type f -name '*.xml' 2>/dev/null | xargs grep -ilE 'udfps|fod|fingerprint|biometrics' 2>/dev/null | head -n 22 || true",
                7_000L,
            )
        }
        val xmlConfigs = readConfigExcerpts(xmlFind.stdout, maxFiles = 18)

        val initFind = runTracked(log, "find_init_rc", "grep -rilE 'fingerprint|biometrics|fod|udfps|goodix|fpc|silead|egis|qfp|tee' /*/etc/init") {
            runner.execRoot("grep -rilE --include='*.rc' 'fingerprint|biometrics|fod|udfps|goodix|fpc|silead|egis|qfp|tee' /vendor/etc/init /odm/etc/init /system/etc/init /system_ext/etc/init 2>/dev/null | head -n 16 || true", 8_000L)
        }
        val initConfigs = readConfigExcerpts(initFind.stdout, maxFiles = 16)

        return PackagesOverlaysAndInitRc(
            biometricRelatedPackages = packages,
            overlayListMatched = overlayMatched,
            fodXmlFiles = xmlConfigs,
            initRcFiles = initConfigs,
        )
    }

    private suspend fun readConfigExcerpts(pathListRaw: String, maxFiles: Int): List<ConfigFileExcerpt> {
        val paths = pathListRaw.lines().map { it.trim() }.filter { it.isNotBlank() }.distinct().take(maxFiles)
        val contents = batchReadFiles(runner, paths, maxBytesPerFile = 5_000)
        return contents.map { (p, text) ->
            val matched = text.lines()
                .filter { line ->
                    val l = line.lowercase()
                    l.contains("fod") || l.contains("udfps") || l.contains("fingerprint") || l.contains("biometric") || l.contains("hbm") || l.contains("service ") || l.contains("chown") || l.contains("chmod")
                }
                .take(40)
            ConfigFileExcerpt(
                path = p,
                partition = detectPartition(p),
                matchedLines = matched,
                rawContentExcerpt = text.take(5_000),
            )
        }
    }

    private suspend fun batchReadFiles(
        runner: CommandRunner,
        paths: List<String>,
        maxBytesPerFile: Int,
    ): Map<String, String> {
        if (paths.isEmpty()) return emptyMap()
        val result = linkedMapOf<String, String>()
        for (chunk in paths.chunked(6)) {
            val script = chunk.joinToString("\n") { p ->
                val q = SuCommandRunner.shellQuote(p)
                """
                echo "===FOD_FILE_START:$p==="
                head -c $maxBytesPerFile $q 2>/dev/null || true
                echo ""
                echo "===FOD_FILE_END==="
                """.trimIndent()
            }
            val res = runner.execRoot(script, 8_000L)
            var currentPath: String? = null
            val sb = StringBuilder()
            for (line in res.stdout.lines()) {
                when {
                    line.startsWith("===FOD_FILE_START:") && line.endsWith("===") -> {
                        currentPath = line.removePrefix("===FOD_FILE_START:").removeSuffix("===")
                        sb.clear()
                    }
                    line == "===FOD_FILE_END===" -> {
                        val cp = currentPath
                        if (cp != null && sb.isNotBlank()) {
                            result[cp] = sb.toString().trim()
                        }
                        currentPath = null
                    }
                    currentPath != null -> {
                        if (sb.isNotEmpty()) sb.append('\n')
                        sb.append(line)
                    }
                }
            }
        }
        return result
    }

    private suspend fun collectDisplayHbmPowerAod(
        log: MutableList<CollectorExecutionEntry>,
        extraSysfsFromPropsAndElf: List<String> = emptyList(),
    ): Triple<DisplayHbmPowerAndAodInventory, List<String>, Map<String, String>> {
        var resolution = "unknown"
        var densityDpi = 0
        var refreshRate = 60f
        runCatching {
            val dm = context.getSystemService(Context.DISPLAY_SERVICE) as? DisplayManager
            @Suppress("DEPRECATION")
            val display = dm?.getDisplay(Display.DEFAULT_DISPLAY)
            val metrics = DisplayMetrics()
            @Suppress("DEPRECATION")
            display?.getRealMetrics(metrics)
            resolution = "${metrics.widthPixels}x${metrics.heightPixels}"
            densityDpi = metrics.densityDpi
            refreshRate = display?.refreshRate ?: 60f
        }

        val findHbm = runTracked(log, "find_hbm_fod_sysfs", "find -L /sys matching hbm/fod/lhbm/dimlayer/fp_state (excluding of_node)") {
            runner.execRoot(
                "find -L /sys/class /sys/devices /sys/kernel -maxdepth 5 -not -path '*/of_node/*' -not -name 'fod_test' \\( -iname '*hbm*' -o -iname '*fod*' -o -iname '*dimlayer*' -o -iname '*fppress*' -o -iname '*udfps*' -o -iname '*lhbm*' -o -iname 'disp_param' -o -iname 'fp_state' \\) 2>/dev/null | head -n 55 || true",
                8_000L,
            )
        }
        val rawCandidatePaths = (findHbm.stdout.lines().map { it.trim() } + extraSysfsFromPropsAndElf)
            .filter { p ->
                p.startsWith("/sys/") &&
                    !p.contains("/of_node/", ignoreCase = true) &&
                    !p.endsWith("/fod_test", ignoreCase = true) &&
                    !p.contains("%d") &&
                    !p.contains("trace_marker", ignoreCase = true)
            }
            .distinct()
        val hbmPaths = DynamicEnrollmentTracer.prioritizeSysfsTargets(rawCandidatePaths)
            .ifEmpty { rawCandidatePaths }
            .take(36)
        val hbmNodes = batchReadSysfs(hbmPaths)
        val hbmBaselines = linkedMapOf<String, String>()
        for (snap in hbmNodes) {
            if (snap.readable && snap.value != null && !snap.path.endsWith("/fod_test") && !snap.path.contains("/of_node/")) {
                hbmBaselines[snap.path] = snap.value
            }
        }

        val findBacklight = runTracked(log, "find_backlight_sysfs", "find -L /sys/class/backlight -maxdepth 3") {
            runner.execRoot("find -L /sys/class/backlight -maxdepth 3 \\( -name 'brightness' -o -name 'max_brightness' -o -name 'actual_brightness' \\) 2>/dev/null | head -n 15 || true", 5_000L)
        }
        val backlightPaths = findBacklight.stdout.lines().map { it.trim() }.filter { it.isNotBlank() }.distinct()
        val backlightNodes = batchReadSysfs(backlightPaths)
        for (snap in backlightNodes) {
            if (snap.readable && snap.value != null && snap.path.endsWith("/brightness")) {
                hbmBaselines[snap.path] = snap.value
            }
        }

        val findDrm = runTracked(log, "find_drm_sysfs", "find -L /sys/class/drm -maxdepth 3") {
            runner.execRoot("find -L /sys/class/drm -maxdepth 3 \\( -name 'status' -o -name 'enabled' -o -name 'disp_param' -o -iname '*hbm*' -o -iname '*aod*' -o -iname '*fod*' \\) 2>/dev/null | head -n 20 || true", 5_000L)
        }
        val drmPaths = findDrm.stdout.lines().map { it.trim() }.filter { it.isNotBlank() }.distinct()
        val drmNodes = batchReadSysfs(drmPaths)
        for (snap in drmNodes) {
            if (snap.readable && snap.value != null && (snap.path.contains("hbm", true) || snap.path.contains("fod", true) || snap.path.endsWith("disp_param"))) {
                hbmBaselines[snap.path] = snap.value
            }
        }

        val probedPropTargets = batchReadSysfs(extraSysfsFromPropsAndElf.filter { !it.contains("%d") && !it.contains("/of_node/") }.take(12))

        val aodCmd = "settings list secure 2>/dev/null | grep -iE 'doze|aod|udfps|fingerprint|screen_brightness' | grep -viE 'pi_pixel_device_cache' || true"
        val aodRes = runTracked(log, "settings_aod_doze", aodCmd) { runner.execRoot(aodCmd, 5_000L) }
        val aodMap = aodRes.stdout.lines().mapNotNull { line ->
            val idx = line.indexOf('=')
            if (idx > 0) {
                val key = line.substring(0, idx).trim()
                val value = line.substring(idx + 1).trim()
                if (key == "pi_pixel_device_cache" || value.length > 400) null
                else key to value.take(300)
            } else null
        }.toMap()

        val dumpsysDisplay = runTracked(log, "dumpsys_display", "dumpsys display") {
            runner.execRoot("dumpsys display 2>/dev/null | head -n 220", 6_000L)
        }
        val dumpsysSf = runTracked(log, "dumpsys_surfaceflinger", "dumpsys SurfaceFlinger") {
            runner.execRoot("dumpsys SurfaceFlinger 2>/dev/null | grep -iE 'hbm|fod|udfps|layer|brightness|hdr|display|refresh|composition' | head -n 110 || true", 6_000L)
        }
        val dumpsysPower = runTracked(log, "dumpsys_power", "dumpsys power") {
            runner.execRoot("dumpsys power 2>/dev/null | grep -iE 'doze|wakefulness|dream|aod|screen|brightness' | head -n 100 || true", 6_000L)
        }

        val monitoredPaths = DynamicEnrollmentTracer.prioritizeSysfsTargets(
            (hbmBaselines.keys + backlightNodes.filter { it.readable && it.path.endsWith("/brightness") }.map { it.path }).distinct()
        )

        return Triple(
            DisplayHbmPowerAndAodInventory(
                screenResolutionPx = resolution,
                screenDensityDpi = densityDpi,
                refreshRateHz = refreshRate,
                hbmAndFodSysfsNodes = hbmNodes,
                backlightNodes = backlightNodes,
                drmDisplayNodes = drmNodes,
                aodAndDozeSettings = aodMap,
                dumpsysDisplayExcerpt = dumpsysDisplay.stdout.take(14_000),
                dumpsysSurfaceFlingerExcerpt = dumpsysSf.stdout.take(10_000),
                dumpsysPowerExcerpt = dumpsysPower.stdout.take(10_000),
                probedPropSysfsTargets = probedPropTargets,
            ),
            monitoredPaths,
            hbmBaselines,
        )
    }

    private suspend fun batchReadSysfs(paths: List<String>): List<SysfsNodeSnapshot> {
        if (paths.isEmpty()) return emptyList()
        val out = mutableListOf<SysfsNodeSnapshot>()
        for (chunk in paths.chunked(20)) {
            val script = chunk.joinToString("\n") { p ->
                val q = SuCommandRunner.shellQuote(p)
                """
                ls_out=$(ls -ldZ $q 2>/dev/null | tr '\n' ' ')
                if [ -d $q ]; then
                  echo "SYSFS_ROW|$p|${'$'}ls_out|__IS_DIRECTORY__"
                elif [ -f $q ] || [ -r $q ]; then
                  val_out=$(head -c 256 $q 2>&1 | tr '\n' ' ')
                  rc=$?
                  if [ ${'$'}rc -ne 0 ]; then
                    echo "SYSFS_ROW|$p|${'$'}ls_out|__READ_ERR__:${'$'}val_out"
                  else
                    echo "SYSFS_ROW|$p|${'$'}ls_out|${'$'}val_out"
                  fi
                elif [ ! -e $q ]; then
                  echo "SYSFS_ROW|$p|${'$'}ls_out|__NOT_FOUND__"
                else
                  echo "SYSFS_ROW|$p|${'$'}ls_out|__NOT_READABLE__"
                fi
                """.trimIndent()
            }
            val res = runner.execRoot(script, 6_000L)
            val parsedMap = linkedMapOf<String, SysfsNodeSnapshot>()
            for (line in res.stdout.lines()) {
                if (!line.startsWith("SYSFS_ROW|")) continue
                val parts = line.split("|", limit = 4)
                if (parts.size < 4) continue
                val p = parts[1]
                val lsParts = parts[2].trim().split(Regex("\\s+"))
                val perms = lsParts.firstOrNull()?.takeIf { it.isNotBlank() }
                val label = lsParts.firstOrNull { it.contains("u:") }
                val rawVal = parts[3].trim()
                val unreadable = isSysfsErrorOutput(rawVal)
                parsedMap[p] = SysfsNodeSnapshot(
                    path = p,
                    readable = !unreadable,
                    value = if (!unreadable) rawVal.take(300) else null,
                    permissions = perms,
                    selinuxLabel = label,
                    error = if (unreadable) rawVal.removePrefix("__READ_ERR__:").ifBlank { "non lisible" } else null,
                )
            }
            for (p in chunk) {
                out.add(
                    parsedMap[p] ?: SysfsNodeSnapshot(
                        path = p,
                        readable = false,
                        value = null,
                        permissions = null,
                        selinuxLabel = null,
                        error = "Sysfs inaccessible",
                    )
                )
            }
        }
        return out
    }

    private suspend fun runTracked(
        log: MutableList<CollectorExecutionEntry>,
        collectorId: String,
        commandDesc: String,
        block: suspend () -> CommandResult,
    ): CommandResult {
        val res = runCatching { block() }.getOrElse { t ->
            CommandResult(-1, "", t.message ?: t.javaClass.simpleName, 0L, false)
        }
        val status = when {
            res.timedOut -> "PARTIAL"
            res.isSuccess && res.stdout.isNotBlank() -> "VERIFIED"
            res.isSuccess -> "PARTIAL"
            else -> "INACCESSIBLE"
        }
        val note = when {
            res.timedOut -> "Timeout lors de l'exécution"
            res.stderr.isNotBlank() -> res.stderr.take(250)
            res.stdout.isBlank() -> "Sortie vide"
            else -> null
        }
        log.add(
            CollectorExecutionEntry(
                collectorId = collectorId,
                status = status,
                commandOrSource = commandDesc,
                durationMs = res.durationMs,
                exitCode = res.exitCode,
                note = note,
            )
        )
        return res
    }

    companion object {
        fun parseGetprop(raw: String): Map<String, String> {
            val map = linkedMapOf<String, String>()
            val regex = Regex("""^\[([^\]]+)\]: \[(.*)\]$""")
            for (line in raw.lines()) {
                val match = regex.matchEntire(line.trim()) ?: continue
                map[match.groupValues[1]] = match.groupValues[2]
            }
            return map
        }

        fun parseLshalLine(line: String): HalInterfaceEntry {
            val parts = line.split(Regex("\\s+")).filter { it.isNotBlank() }
            val ifaceIdx = parts.indexOfFirst { it.contains("::") }
            if (ifaceIdx >= 0) {
                val iface = parts[ifaceIdx]
                val flags = parts.getOrNull(0)?.takeIf { ifaceIdx > 0 } ?: "hwbinder"
                val registeredToken = parts.getOrNull(1)?.takeIf { ifaceIdx >= 2 }
                    ?: parts.firstOrNull { it == "Y" || it == "N" || it == "?" || it.equals("alive", true) }
                    ?: "unknown"
                val statusStr = when (registeredToken) {
                    "Y" -> "alive (Y)"
                    "N" -> "not_registered_vintf (N)"
                    else -> registeredToken
                }
                val pid = parts.drop(ifaceIdx + 1).firstOrNull { it.all(Char::isDigit) }
                    ?: parts.firstOrNull { it.all(Char::isDigit) }
                return HalInterfaceEntry(
                    interfaceName = iface,
                    transport = flags,
                    status = statusStr,
                    pid = pid,
                    rawLine = line,
                )
            }
            return HalInterfaceEntry(
                interfaceName = parts.firstOrNull() ?: line,
                transport = parts.getOrNull(1) ?: "unknown",
                status = parts.getOrNull(2) ?: "unknown",
                pid = parts.firstOrNull { it.all(Char::isDigit) },
                rawLine = line,
            )
        }

        fun parseUdfpsLocations(raw: String, props: Map<String, String> = emptyMap()): List<UdfpsLocationEntry> {
            val entries = mutableListOf<UdfpsLocationEntry>()
            val coordRegex = Regex("""(\d+)\s*[,|]\s*(\d+)\s*[,|]\s*(\d+)""")
            for (line in raw.lines()) {
                val l = line.trim()
                if (l.contains("udfps", ignoreCase = true) ||
                    l.contains("sensorLocation", ignoreCase = true) ||
                    l.contains("SensorLocation", ignoreCase = true) ||
                    l.contains("fod", ignoreCase = true)
                ) {
                    val m = coordRegex.find(l)
                    entries.add(
                        UdfpsLocationEntry(
                            source = if (l.contains("SensorLocationInternal")) "dumpsys_sensor_location" else "dumpsys_line",
                            sensorId = Regex("""sensorId[=:]\s*(\d+)""").find(l)?.groupValues?.get(1),
                            xPx = m?.groupValues?.get(1)?.toIntOrNull(),
                            yPx = m?.groupValues?.get(2)?.toIntOrNull(),
                            radiusPx = m?.groupValues?.get(3)?.toIntOrNull(),
                            rawLine = l.take(300),
                        )
                    )
                }
            }
            for ((k, v) in props) {
                val kl = k.lowercase()
                if (kl.contains("sensor_location") || kl.contains("fod.location") || kl.contains("udfps") || kl.contains("fod_pos")) {
                    val m = coordRegex.find(v)
                    if (m != null) {
                        entries.add(
                            UdfpsLocationEntry(
                                source = "prop:$k",
                                sensorId = null,
                                xPx = m.groupValues[1].toIntOrNull(),
                                yPx = m.groupValues[2].toIntOrNull(),
                                radiusPx = m.groupValues[3].toIntOrNull(),
                                rawLine = "$k=$v".take(300),
                            )
                        )
                    }
                }
            }
            return entries.distinctBy { it.rawLine }.take(25)
        }

        private fun extractUdfpsKeyLines(raw: String): Map<String, String> {
            val result = linkedMapOf<String, String>()
            for (line in raw.lines()) {
                val lower = line.lowercase()
                if (lower.contains("udfps") || lower.contains("fod") || lower.contains("fingerprint") || lower.contains("hbm") || lower.contains("biometric")) {
                    val clean = line.trim()
                    if (clean.isNotBlank() && result.size < 60) {
                        result["line_${result.size}"] = clean.take(260)
                    }
                }
            }
            return result
        }

        fun isSysfsErrorOutput(rawVal: String): Boolean {
            if (rawVal.isBlank()) return true
            val l = rawVal.lowercase()
            return rawVal.startsWith("__READ_ERR__:") ||
                rawVal == "__NOT_READABLE__" ||
                rawVal == "__IS_DIRECTORY__" ||
                rawVal == "__NOT_FOUND__" ||
                l.contains("i/o error") ||
                l.contains("input/output error") ||
                l.contains("permission denied") ||
                l.contains("no such device") ||
                l.contains("no such file") ||
                l.contains("invalid argument") ||
                l.contains("is a directory") ||
                l.startsWith("head:") ||
                l.startsWith("cat:")
        }

        fun detectPartition(path: String): String = when {
            path.startsWith("/vendor") -> "vendor"
            path.startsWith("/odm") -> "odm"
            path.startsWith("/system_ext") -> "system_ext"
            path.startsWith("/product") -> "product"
            path.startsWith("/apex") -> "apex"
            path.startsWith("/system") -> "system"
            else -> "other"
        }
    }
}
