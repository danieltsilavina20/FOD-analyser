package com.example

import com.example.fod.analyzer.FodCausalAnalyzer
import com.example.fod.collector.ElfAndVintfCollector
import com.example.fod.collector.StaticSystemCollector
import com.example.fod.elf.ElfParser
import com.example.fod.export.JsonReportExporter
import com.example.fod.model.AidlServiceEntry
import com.example.fod.model.AnalysisMetadata
import com.example.fod.model.CollectorExecutionEntry
import com.example.fod.model.DisplayHbmPowerAndAodInventory
import com.example.fod.model.DynamicEnrollmentTrace
import com.example.fod.model.EpistemicStatus
import com.example.fod.model.FodSystemAnalysis
import com.example.fod.model.HalInterfaceEntry
import com.example.fod.model.HalVintfAndBinderInventory
import com.example.fod.model.MissingElfDependency
import com.example.fod.model.NativeBinariesAndElfAudit
import com.example.fod.model.PackageEntry
import com.example.fod.model.PackagesOverlaysAndInitRc
import com.example.fod.model.ProcessEntry
import com.example.fod.model.SelinuxAndPermissionsInventory
import com.example.fod.model.SysfsNodeSnapshot
import com.example.fod.model.SysfsTimelineSample
import com.example.fod.model.SystemPropertiesInventory
import com.example.fod.model.TouchEventSample
import com.example.fod.model.UdfpsAndSensorConfig
import com.example.fod.model.UdfpsLocationEntry
import com.example.fod.root.CommandResult
import com.example.fod.root.CommandRunner
import com.example.fod.root.ExportFileResult
import com.example.fod.root.LiveCaptureHandle
import com.example.fod.root.RootCheckResult
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder

import com.example.fod.analyzer.CrossRomDiffEngine
import com.example.fod.analyzer.SelinuxCilSynthesizer
import com.example.fod.collector.DynamicEnrollmentTracer
import com.example.fod.model.PropTargetCheck
import com.example.fod.model.ProprietaryExtensionAudit

class FodDiagnosticEngineTest {


    @Test
    fun `elf parser extracts DT_NEEDED and SONAME from synthetic ELF64`() {
        val bytes = buildSyntheticElf64(
            soname = "libfod_test.so",
            needed = listOf("libc++.so", "libmissing_vendor.so"),
        )
        val result = ElfParser.parse(bytes)
        assertTrue(result.valid)
        assertEquals("ELF64", result.elfClass)
        assertEquals("AArch64", result.machine)
        assertEquals("libfod_test.so", result.soname)
        assertEquals(listOf("libc++.so", "libmissing_vendor.so"), result.dtNeeded)
    }

    @Test
    fun `elf parser rejects non-elf buffer`() {
        val result = ElfParser.parse("NOT_AN_ELF_FILE_PADDING_PADDING_PADDING_PADDING_PADDING".toByteArray())
        assertFalse(result.valid)
    }

    @Test
    fun `causal analyzer pinpoints HBM breakpoint when touch occurs without HBM transition`() {
        val analysis = baseAnalysis(
            missingLibs = emptyList(),
            touchEvents = listOf(
                TouchEventSample("10.001", "/dev/input/event2", "EV_KEY", "BTN_TOUCH", "DOWN", "[10.001] BTN_TOUCH DOWN")
            ),
            hbmChanged = false,
            enrollCallbacks = emptyList(),
        )
        val report = FodCausalAnalyzer().analyze(analysis)
        assertTrue(report.firstBreakpoint.breakpointDetected)
        assertEquals("STAGE_5_ILLUMINATION_HBM_DISPLAY", report.firstBreakpoint.stageId)
        assertTrue(report.hypothesesRanked.any { it.id == "HYP_HBM_BRIDGE_MISSING" })
        assertTrue(report.gsiMinimalPatchRecommendations.all { !it.requiresVendorOrBootModification })
    }

    @Test
    fun `causal analyzer pinpoints stage 1 when ELF dependency is missing`() {
        val analysis = baseAnalysis(
            missingLibs = listOf(
                MissingElfDependency("/vendor/bin/hw/android.hardware.biometrics.fingerprint@2.1-service", "libvendor_fp.so", listOf("/vendor/lib64"))
            ),
            touchEvents = emptyList(),
            hbmChanged = false,
            enrollCallbacks = emptyList(),
        )
        val report = FodCausalAnalyzer().analyze(analysis)
        assertTrue(report.firstBreakpoint.breakpointDetected)
        assertEquals("STAGE_1_HAL_AND_VINTF", report.firstBreakpoint.stageId)
        assertEquals(EpistemicStatus.VERIFIED_FACT, report.firstBreakpoint.epistemicStatus)
    }

    @Test
    fun `json exporter serializes both versioned schemas cleanly`() {
        val analysis = baseAnalysis(emptyList(), emptyList(), hbmChanged = true, enrollCallbacks = listOf("onEnrollResult remaining=0"))
        val report = FodCausalAnalyzer().analyze(analysis)
        val exporter = JsonReportExporter(FakeRunner())
        val analysisJson = exporter.serializeSystemAnalysis(analysis)
        val reportJson = exporter.serializeDiagnosticReport(report)
        assertTrue(analysisJson.contains("\"schema_version\": \"1.1.0\""))
        assertTrue(analysisJson.contains("\"document_type\": \"fod_system_analysis\""))
        assertTrue(reportJson.contains("\"schema_version\": \"1.1.0\""))
        assertTrue(reportJson.contains("\"document_type\": \"fod_diagnostic_report\""))
    }

    @Test
    fun `udfps parser handles pipe-separated vendor sensor location property`() {
        val locations = StaticSystemCollector.parseUdfpsLocations(
            raw = "Fps state: 0",
            props = mapOf("persist.vendor.fingerprint.sensor_location" to "540|1810|95"),
        )
        assertEquals(1, locations.size)
        assertEquals(540, locations[0].xPx)
        assertEquals(1810, locations[0].yPx)
        assertEquals(95, locations[0].radiusPx)
        assertEquals("prop:persist.vendor.fingerprint.sensor_location", locations[0].source)
    }

    @Test
    fun `lshal parser extracts actual HIDL interface name and PID instead of flag columns`() {
        val entry = StaticSystemCollector.parseLshalLine(
            "DM,FC N vendor.goodix.hardware.biometrics.fingerprint@2.1::IGoodixFingerprintDaemon/default                    0/1        1562"
        )
        assertEquals(
            "vendor.goodix.hardware.biometrics.fingerprint@2.1::IGoodixFingerprintDaemon/default",
            entry.interfaceName,
        )
        assertEquals("DM,FC", entry.transport)
        assertEquals("not_registered_vintf (N)", entry.status)
        assertEquals("1562", entry.pid)
    }

    @Test
    fun `elf collector whitelists LLNDK libbinder_ndk and extracts vendor sysfs strings`() {
        assertTrue(ElfAndVintfCollector.isLlndkLibrary("libbinder_ndk.so"))
        assertFalse(ElfAndVintfCollector.isLlndkLibrary("libvendor_proprietary.so"))

        val fakeRoData = "/sys/devices/platform/soc/soc:qcom,dsi-display/fod_ui\u0000persist.vendor.fingerprint.type\u0000notifyFingerDown\u0000"
            .toByteArray(Charsets.US_ASCII)
        val strings = ElfAndVintfCollector.extractFodBinaryStrings("/vendor/lib64/libudfpshandler.so", fakeRoData)
        assertTrue(strings.sysfsAndDevPaths.contains("/sys/devices/platform/soc/soc:qcom,dsi-display/fod_ui"))
        assertTrue(strings.propertyKeys.contains("persist.vendor.fingerprint.type"))
        assertTrue(strings.fodHbmSymbols.contains("notifyFingerDown"))
    }

    @Test
    fun `sysfs error detector rejects fod_test IO error and prevents false HBM transition`() {
        assertTrue(StaticSystemCollector.isSysfsErrorOutput("head: /sys/devices/virtual/touch/tp_dev/fod_test: I/O error"))
        assertFalse(StaticSystemCollector.isSysfsErrorOutput("0"))

        val parsed = DynamicEnrollmentTracer.parseSysfsTimeline(
            raw = "1000|/sys/devices/virtual/touch/tp_dev/fod_test=\n1000|/sys/class/drm/card0-DSI-1/hbm=0",
            baselines = mapOf(
                "/sys/devices/virtual/touch/tp_dev/fod_test" to "head: /sys/devices/virtual/touch/tp_dev/fod_test: I/O error",
                "/sys/class/drm/card0-DSI-1/hbm" to "0",
            ),
            captureStartMs = 900L,
        )
        assertTrue(parsed.none { it.changedFromBaseline })
    }

    @Test
    fun `causal analyzer rejects false Stage 5 6 7 pass on real GSI callback null and onAcquired only failure`() {
        val gsiBroken = baseAnalysis(
            missingLibs = emptyList(),
            touchEvents = listOf(
                TouchEventSample("100.100", "/dev/input/event2", "EV_KEY", "BTN_TOUCH", "DOWN", "BTN_TOUCH DOWN"),
                TouchEventSample("100.450", "/dev/input/event2", "EV_KEY", "BTN_TOUCH", "UP", "BTN_TOUCH UP"),
            ),
            hbmChanged = false,
            enrollCallbacks = listOf(
                "1765000000.120  2996  2996 W UdfpsDisplayMode: disable | onDisabled is null",
                "1765000000.220  2075  2075 D GF_HAL  : onAcquired(7, 22)",
            ),
        ).let { base ->
            base.copy(
                proprietaryExtensionAudit = ProprietaryExtensionAudit(
                    propTargetPathChecks = listOf(
                        PropTargetCheck("persist.sys.hbmservice_file", "/sys/class/backlight/panel0-backlight/hbm_mode", false, false, "ENOENT_missing_target"),
                    ),
                ),
                dynamicEnrollmentTrace = base.dynamicEnrollmentTrace.copy(
                    logcatMatchedLines = listOf(
                        "1765000000.100  6369  6369 E FingerprintCallback: sendUdfpsPointerDown, callback null",
                        "1765000000.120  2996  2996 W UdfpsDisplayMode: disable | onDisabled is null",
                        "1765000000.150  2996  2996 E BufferQueueProducer: [SurfaceView[UdfpsControllerOverlay]]: disconnect: not connected (req=2)",
                        "1765000000.220  2075  2075 D GF_HAL  : onAcquired(7, 22)",
                    ),
                    errorCallbacks = listOf(
                        "1765000000.100  6369  6369 E FingerprintCallback: sendUdfpsPointerDown, callback null",
                    ),
                    binderErrorBreakdown = listOf(
                        "1765000000.100  6369  6369 E FingerprintCallback: sendUdfpsPointerDown, callback null",
                    ),
                    challengeEvents = listOf("generateChallenge"),
                    resolvedPids = mapOf("6369" to "com.android.settings", "2996" to "com.android.systemui"),
                ),
            )
        }

        val report = FodCausalAnalyzer().analyze(gsiBroken)
        val stage5 = report.causalPipelineStages.first { it.stageId == "STAGE_5_ILLUMINATION_HBM_DISPLAY" }
        val stage6 = report.causalPipelineStages.first { it.stageId == "STAGE_6_TEE_CHALLENGE_AND_HAL_ENROLL" }
        val stage7 = report.causalPipelineStages.first { it.stageId == "STAGE_7_SENSOR_ACQUIRE_AND_CALLBACK" }
        assertEquals("FAIL", stage5.status)
        assertEquals("FAIL", stage6.status)
        assertEquals("FAIL", stage7.status)
        assertEquals("FAILED_WITH_CALLBACK_ERROR", report.executiveSummary.enrollmentOutcome)
        assertTrue(report.hypothesesRanked.any { it.id == "HYP_WRONG_HBM_PROP_PATH" })
        assertTrue(report.hypothesesRanked.any { it.id == "HYP_UDFPS_CALLBACK_NULL" })
        assertEquals(350L, report.fingerDownCausalTrace?.touchDurationMs)
        assertTrue(report.fingerDownCausalTrace?.callbackNullErrorsDetected == true)
    }

    @Test
    fun `selinux cil synthesizer aggregates denials into valid CIL allow statements`() {
        val avc1 = "[dmesg] type=1400 audit(0.0:1): avc: denied { search } for comm=\"qseecomd\" name=\"persist\" dev=\"dm-6\" scontext=u:r:tee:s0 tcontext=u:object_r:unlabeled:s0 tclass=dir permissive=0"
        val avc2 = "[logcat] type=1400 audit(0.0:2): avc: denied { find } for pid=2075 comm=\"hw@1.0\" interface=com.fingerprints.extension::IFingerprintOptical scontext=u:r:hal_fingerprint_default:s0 tcontext=u:object_r:default_android_hwservice:s0 tclass=hwservice_manager permissive=0"
        val p1 = com.example.fod.collector.DeepFodExtensionCollector.parseAvcDenialLine(avc1)!!
        val p2 = com.example.fod.collector.DeepFodExtensionCollector.parseAvcDenialLine(avc2)!!

        val rules = SelinuxCilSynthesizer.synthesizeFromParsed(listOf(p1, p2))
        assertEquals(2, rules.size)
        assertTrue(rules.any { it.cilStatement == "(allow tee unlabeled (dir (search)))" && it.isFodTeeDisplayCritical })
        assertTrue(rules.any { it.cilStatement == "(allow hal_fingerprint_default default_android_hwservice (hwservice_manager (find)))" && it.isFodTeeDisplayCritical })
    }

    @Test
    fun `cross rom diff parses legacy 1_0_0 json and detects property and HAL divergences`() {
        val legacyRefJson = JsonReportExporter(FakeRunner())
            .serializeSystemAnalysis(baseAnalysis(emptyList(), emptyList(), hbmChanged = true, enrollCallbacks = emptyList()))
            .replace("\"1.1.0\"", "\"1.0.0\"")
        val parsedRef = CrossRomDiffEngine.parseReferenceAnalysis(legacyRefJson)
        assertTrue(parsedRef != null)

        val currentGsi = baseAnalysis(emptyList(), emptyList(), hbmChanged = false, enrollCallbacks = emptyList()).copy(
            systemProperties = SystemPropertiesInventory(
                biometricProps = emptyMap(),
                fingerprintProps = mapOf("ro.hardware.fingerprint" to "goodix"),
                fodUdfpsProps = mapOf(
                    "persist.sys.phh.fod.xiaomi" to "true",
                    "persist.sys.hbmservice_file" to "/sys/class/backlight/panel0-backlight/hbm_mode",
                ),
                displayHbmProps = emptyMap(),
                aodDozeProps = emptyMap(),
                vendorTrebleProps = mapOf("ro.vndk.version" to "33"),
                teeProps = emptyMap(),
                matchedRawCount = 4,
            ),
            halVintfBinder = HalVintfAndBinderInventory(
                hidlInterfaces = listOf(
                    HalInterfaceEntry("vendor.oplus.hardware.biometrics.fingerprint@2.1::IBiometricsFingerprint/default", "hwbinder", "alive", "900", "alive"),
                ),
                aidlServices = emptyList(),
                vintfFiles = emptyList(),
                biometricAndDisplayProcesses = emptyList(),
                binderServiceListMatched = emptyList(),
            ),
            proprietaryExtensionAudit = ProprietaryExtensionAudit(
                propTargetPathChecks = listOf(
                    PropTargetCheck("persist.sys.hbmservice_file", "/sys/class/backlight/panel0-backlight/hbm_mode", false, false, "ENOENT_missing_target"),
                ),
            ),
        )

        val diff = CrossRomDiffEngine.compare(parsedRef!!, currentGsi)
        assertTrue(diff.missingHalInterfaces.contains("android.hardware.biometrics.fingerprint@2.1::IBiometricsFingerprint/default"))
        assertTrue(diff.extraOrConflictingHalInterfaces.any { it.contains("oplus") })
        assertTrue(diff.priorityGsiFixes.any { it.contains("persist.sys.hbmservice_file") })
    }

    @Test
    fun `dynamic tracer filters magisk and fodanalyzer self noise and resolves PIDs`() {
        val rawLog = """
            1765000000.100  1234  1234 W NotificationService: Package com.topjohnwu.magisk is above allowed toast quota
            1765000000.200  9999  9999 D FodAnalyzer: fingerprint self log
            1765000000.300  6369  6369 E FingerprintCallback: sendUdfpsPointerDown, callback null
        """.trimIndent()
        val filtered = DynamicEnrollmentTracer.parseFilteredLogcat(rawLog)
        assertEquals(1, filtered.size)
        assertTrue(filtered[0].contains("FingerprintCallback"))

        val resolved = DynamicEnrollmentTracer.resolvePidsFromSnapshot(
            psRaw = "PID UID NAME ARGS\n6369 1000 com.android.settings com.android.settings",
            logLines = filtered,
        )
        assertEquals("com.android.settings", resolved["6369"])
    }

    @Test
    fun `getprop and prints stats regexes parse standard output without unescaped ICU brackets`() {
        val props = StaticSystemCollector.parseGetprop(
            "[persist.sys.hbmservice_file]: [/sys/class/backlight/panel0-backlight/hbm_mode]\n" +
                "[persist.vendor.fingerprint.sensor_location]: [540|1810|95]"
        )
        assertEquals("/sys/class/backlight/panel0-backlight/hbm_mode", props["persist.sys.hbmservice_file"])
        assertEquals("540|1810|95", props["persist.vendor.fingerprint.sensor_location"])

        val prints = DynamicEnrollmentTracer.extractPrintsStats("prints: [enroll=0, count=0]")
        assertEquals("enroll=0, count=0", prints)
    }

    @Test
    fun `causal analyzer produces standalone vendor_vs_gsi_contract_gaps without reference ROM`() {
        val gsiAnalysis = baseAnalysis(
            missingLibs = emptyList(),
            touchEvents = listOf(
                TouchEventSample("10.100", "/dev/input/event2", "EV_KEY", "BTN_TOUCH", "DOWN", "BTN_TOUCH DOWN"),
                TouchEventSample("10.400", "/dev/input/event2", "EV_KEY", "BTN_TOUCH", "UP", "BTN_TOUCH UP"),
            ),
            hbmChanged = false,
            enrollCallbacks = listOf("10.200 2075 2075 D GF_HAL: onAcquired(7, 22)"),
        ).let { base ->
            base.copy(
                systemProperties = base.systemProperties.copy(
                    fingerprintProps = base.systemProperties.fingerprintProps + mapOf(
                        "init.svc.fps_hal.oplus.compat" to "stopped"
                    ),
                    fodUdfpsProps = base.systemProperties.fodUdfpsProps + mapOf(
                        "persist.sys.hbmservice_file" to "/sys/class/backlight/panel0-backlight/hbm_mode",
                        "persist.sys.udfps.custom" to "false",
                    ),
                ),
                halVintfBinder = base.halVintfBinder.copy(
                    hidlInterfaces = listOf(
                        HalInterfaceEntry(
                            "vendor.goodix.hardware.biometrics.fingerprint@2.1::IGoodixFingerprintDaemon/default",
                            "DM,FC",
                            "not_registered_vintf (N)",
                            "2075",
                            "DM,FC N vendor.goodix...",
                        )
                    )
                ),
                selinuxPermissions = base.selinuxPermissions.copy(
                    avcDenialsMatched = listOf(
                        "type=1400 audit(0.0:1): avc: denied { search } for comm=\"qseecomd\" name=\"persist\" scontext=u:r:tee:s0 tcontext=u:object_r:unlabeled:s0 tclass=dir permissive=0",
                        "type=1400 audit(0.0:2): avc: denied { find } for pid=2075 interface=com.fingerprints.extension::IFingerprintOptical scontext=u:r:hal_fingerprint_default:s0 tcontext=u:object_r:default_android_hwservice:s0 tclass=hwservice_manager permissive=0",
                    )
                ),
                displayHbmPowerAod = base.displayHbmPowerAod.copy(
                    dumpsysDisplayExcerpt = "DisplayDeviceConfig{ mHbmData=null }",
                ),
                proprietaryExtensionAudit = ProprietaryExtensionAudit(
                    propTargetPathChecks = listOf(
                        PropTargetCheck("persist.sys.hbmservice_file", "/sys/class/backlight/panel0-backlight/hbm_mode", false, false, "ENOENT_missing_target"),
                    ),
                    vendorExtensionInterfaces = listOf("vendor.goodix.hardware.biometrics.fingerprint@2.1::IGoodixFingerprintDaemon/default"),
                ),
                dynamicEnrollmentTrace = base.dynamicEnrollmentTrace.copy(
                    logcatMatchedLines = listOf(
                        "10.150 6369 6369 E FingerprintCallback: sendUdfpsPointerDown, callback null",
                        "10.160 2996 2996 W UdfpsDisplayMode: disable | onDisabled is null",
                        "10.170 2996 2996 E BufferQueueProducer: [SurfaceView[UdfpsControllerOverlay]]: disconnect: not connected (req=2)",
                    ),
                    errorCallbacks = listOf("10.150 6369 6369 E FingerprintCallback: sendUdfpsPointerDown, callback null"),
                    binderErrorBreakdown = listOf("10.150 6369 6369 E FingerprintCallback: sendUdfpsPointerDown, callback null"),
                ),
            )
        }

        val report = FodCausalAnalyzer().analyze(gsiAnalysis)
        val gapIds = report.vendorVsGsiContractGaps.map { it.id }
        assertTrue(gapIds.contains("GAP_HBM_DISPLAY_BRIDGE"))
        assertTrue(gapIds.contains("GAP_UDFPS_CALLBACK_OVERLAY"))
        assertTrue(gapIds.contains("GAP_HAL_VINTF_EXTENSION"))
        assertTrue(gapIds.contains("GAP_TEE_PERSIST_SELINUX"))
        assertTrue(gapIds.contains("GAP_ENROLL_COMPLETION"))
        assertTrue(report.crossRomDiff == null)
    }

    @Test
    fun `dynamic tracer parses Android 16_17 JSON prints stats and real enrollment progress`() {
        val pre = """{"service":"FingerprintProvider\/default","prints":[{"id":0,"count":2}]}"""
        val post = """{"service":"FingerprintProvider\/default","prints":[{"id":0,"count":3}]}"""
        assertEquals("""{"id":0,"count":2}""", DynamicEnrollmentTracer.extractPrintsStats(pre))
        assertTrue(
            DynamicEnrollmentTracer.hasRealEnrollProgress(
                logcatLines = emptyList(),
                enrollCallbacks = emptyList(),
                preDumpsys = pre,
                postDumpsys = post,
            )
        )
        assertFalse(
            DynamicEnrollmentTracer.hasRealEnrollProgress(
                logcatLines = emptyList(),
                enrollCallbacks = emptyList(),
                preDumpsys = pre,
                postDumpsys = pre,
            )
        )
    }

    @Test
    fun `prioritizeSysfsTargets filters of_node and fod_test and ranks panel HBM nodes first`() {
        val rawNodes = listOf(
            "/sys/class/regulator/regulator.5/of_node/fod_ui",
            "/sys/devices/virtual/touch/tp_dev/fod_test",
            "/sys/class/regulator/regulator.5/hbm",
            "/sys/devices/platform/soc/soc:qcom,dsi-display/fod_ui",
            "/sys/devices/platform/soc/soc:qcom,dsi-display/hbm",
        )
        val ranked = DynamicEnrollmentTracer.prioritizeSysfsTargets(rawNodes)
        assertFalse(ranked.any { it.contains("/of_node/") || it.endsWith("/fod_test") })
        assertTrue(ranked.indexOf("/sys/devices/platform/soc/soc:qcom,dsi-display/hbm") < ranked.indexOf("/sys/class/regulator/regulator.5/hbm"))
        assertTrue(ranked.indexOf("/sys/devices/platform/soc/soc:qcom,dsi-display/fod_ui") < ranked.indexOf("/sys/class/regulator/regulator.5/hbm"))
    }

    @Test
    fun `causal analyzer avoids false CRITICAL blockers on healthy Custom ROM with mHbmData null and AIDL HAL`() {
        val healthyCustom = baseAnalysis(
            missingLibs = emptyList(),
            touchEvents = listOf(
                TouchEventSample("10.100", "/dev/input/event2", "EV_KEY", "BTN_TOUCH", "DOWN", "BTN_TOUCH DOWN")
            ),
            hbmChanged = true,
            enrollCallbacks = listOf("onEnrollResult remaining=0"),
        ).let { base ->
            base.copy(
                halVintfBinder = base.halVintfBinder.copy(
                    hidlInterfaces = listOf(
                        HalInterfaceEntry(
                            "vendor.goodix.hardware.biometrics.fingerprint@2.1::IGoodixFingerprintDaemon/default",
                            "DM,FC",
                            "not_registered_vintf (N)",
                            "2075",
                            "DM,FC N vendor.goodix...",
                        )
                    ),
                    aidlServices = listOf(
                        AidlServiceEntry("android.hardware.biometrics.fingerprint.IFingerprint/default", "1 android.hardware.biometrics.fingerprint.IFingerprint/default")
                    ),
                ),
                udfpsAndSensor = base.udfpsAndSensor.copy(
                    systemUiUdfpsConfigs = emptyMap(),
                    frameworkResUdfpsConfigs = emptyMap(),
                ),
                selinuxPermissions = base.selinuxPermissions.copy(
                    avcDenialsMatched = listOf(
                        "type=1400 audit(0.0:2): avc: denied { find } for pid=2075 interface=com.fingerprints.extension::IFingerprintOptical scontext=u:r:hal_fingerprint_default:s0 tcontext=u:object_r:default_android_hwservice:s0 tclass=hwservice_manager permissive=0"
                    )
                ),
                displayHbmPowerAod = base.displayHbmPowerAod.copy(
                    dumpsysDisplayExcerpt = "DisplayDeviceConfig{ mHbmData=null }"
                ),
            )
        }

        val report = FodCausalAnalyzer().analyze(healthyCustom)
        val gapIds = report.vendorVsGsiContractGaps.map { it.id }
        assertFalse(report.firstBreakpoint.breakpointDetected)
        assertFalse(gapIds.contains("GAP_HBM_DISPLAY_BRIDGE"))
        assertFalse(gapIds.contains("GAP_UDFPS_CALLBACK_OVERLAY"))
        assertFalse(gapIds.contains("GAP_HAL_VINTF_EXTENSION"))
        assertEquals("FOD_CHAIN_OPERATIONAL", report.executiveSummary.overallStatus)
    }

    @Test
    fun `causal analyzer marks dynamic stages INACCESSIBLE when live capture failed to start`() {
        val noLiveTraceRom = baseAnalysis(
            missingLibs = emptyList(),
            touchEvents = emptyList(),
            hbmChanged = false,
            enrollCallbacks = emptyList(),
        ).let { base ->
            base.copy(
                dynamicEnrollmentTrace = base.dynamicEnrollmentTrace.copy(
                    captureDurationMs = 0L,
                    hbmSysfsTimeline = emptyList(),
                    logcatMatchedLines = emptyList(),
                    challengeEvents = emptyList(),
                    preEnrollFingerprintDumpsys = """{"prints":[{"id":0,"count":2}]}""",
                    postEnrollFingerprintDumpsys = """{"prints":[{"id":0,"count":3}]}""",
                    eventLogsMatched = listOf("live_capture_start_error: exit=-1, timedOut=true"),
                )
            )
        }

        val report = FodCausalAnalyzer().analyze(noLiveTraceRom)
        assertFalse(report.firstBreakpoint.breakpointDetected)
        assertEquals("INACCESSIBLE", report.causalPipelineStages.first { it.stageId == "STAGE_4_TOUCH_AND_GEOMETRY" }.status)
        assertEquals("INACCESSIBLE", report.causalPipelineStages.first { it.stageId == "STAGE_5_ILLUMINATION_HBM_DISPLAY" }.status)
        assertEquals("INACCESSIBLE", report.causalPipelineStages.first { it.stageId == "STAGE_6_TEE_CHALLENGE_AND_HAL_ENROLL" }.status)
        assertEquals("PASS", report.causalPipelineStages.first { it.stageId == "STAGE_7_SENSOR_ACQUIRE_AND_CALLBACK" }.status)
        assertEquals("ENROLLED_WITHOUT_LIVE_TRACE", report.executiveSummary.overallStatus)
    }

    @Test
    fun `causal analyzer avoids false failures on working Android 17 Xiaomi AIDL FOD ROM with UI artifacts and GMS or app noise`() {
        val nekogramAvc = com.example.fod.collector.DeepFodExtensionCollector.parseAvcDenialLine(
            "[32774.228] type=1400 audit(0.0:1): avc: denied { relabelfrom } for comm=\"cacheClearQueue\" name=\"a.jpg\" scontext=u:r:untrusted_app_34:s0 tcontext=u:object_r:media_rw_data_file:s0 tclass=file permissive=0 app=tw.nekomimi.nekogram"
        )!!
        val workingTucana = baseAnalysis(
            missingLibs = emptyList(),
            touchEvents = listOf(
                TouchEventSample("35210.587", "/dev/input/event4", "EV_KEY", "BTN_TOUCH", "DOWN", "BTN_TOUCH=DOWN"),
                TouchEventSample("35211.053", "/dev/input/event4", "EV_KEY", "BTN_TOUCH", "UP", "BTN_TOUCH=UP"),
            ),
            hbmChanged = true,
            enrollCallbacks = listOf(
                "1796703840.338  1480  1480 D FingerprintHal: fingerprint_enroll",
                "1796703840.908  1480  1688 D FingerprintHal: [goodixExtCmd] set HBM and CYAN status : 1",
                "1796703841.337  1480  1663 D android.hardware.biometrics.fingerprint-service.xiaomi: onEnrollResult(fid=-414513504, gid=0, rem=14)",
            ),
        ).let { base ->
            base.copy(
                metadata = base.metadata.copy(isGsiDetected = false, androidRelease = "17", androidSdk = 37),
                udfpsAndSensor = base.udfpsAndSensor.copy(
                    udfpsSensorLocations = listOf(
                        UdfpsLocationEntry("dumpsys_line", null, null, null, null, "udfpsTransitionToFullShadeProgress: 0.0"),
                        UdfpsLocationEntry("prop:persist.vendor.fingerprint.sensor_location", "0", 540, 1810, 95, "540|1810|95"),
                    )
                ),
                halVintfBinder = base.halVintfBinder.copy(
                    aidlServices = listOf(
                        AidlServiceEntry("android.hardware.biometrics.fingerprint.IFingerprint/default", "1 android.hardware.biometrics.fingerprint.IFingerprint/default")
                    ),
                ),
                selinuxPermissions = base.selinuxPermissions.copy(
                    avcDenialsMatched = emptyList(),
                    parsedAvcDenials = listOf(nekogramAvc),
                ),
                dynamicEnrollmentTrace = base.dynamicEnrollmentTrace.copy(
                    challengeEvents = emptyList(),
                    logcatMatchedLines = listOf(
                        "1796703835.776  3057  4268 I libbinder.IPCThreadState: oneway function results for code 1 on binder at 0xb400007d1805c020 will be dropped but finished with status UNKNOWN_TRANSACTION and reply parcel size 80",
                        "1796709289.713  3057  6532 I NullBinder: NullBinder for com.google.android.gms.lockbox.service.START triggering remote TransactionTooLargeException due to Service without Chimera impl, calling uid: 10253, calling pid: 5251",
                        "1796709289.714  5251  5324 E JavaBinder: !!! FAILED BINDER TRANSACTION !!!  (parcel size = 408)",
                        "1796709289.715  5251  5324 W GmsClient: android.os.DeadObjectException: Transaction failed on small parcel; remote process probably died, but this could also be caused by running out of binder buffer space",
                        "1796709294.764  1627 11976 W ActivityManager: pid 5251 com.google.android.gms sent binder code 46 with flags 0 and got error -2147483646",
                        "1796703840.336  1627  2291 D BiometricScheduler: [Started] {[33] com.android.server.biometrics.sensors.fingerprint.aidl.FingerprintEnrollClient, proto=2, owner=com.android.settings}",
                        "1796703840.338  1480  1480 D FingerprintHal: fingerprint_enroll",
                        "1796703840.344  1480  1480 D [GF_HAL][HalContext]: [invokeCommand] err = 0, errno = GF_SUCCESS",
                        "1796704818.829  1480  1663 E [GF_HAL][CaEntry]: [sendCommand] QSEE TEE execute command failed.",
                        "1796704818.829  1480  1663 D [GF_HAL][HalContext]: [invokeCommand] err = 1047, errno = GF_ERROR_DUPLICATE_AREA",
                        "1796703840.949 29485 29485 E FingerprintCallback: sendUdfpsPointerDown, callback null",
                        "1796703841.237  2381  2381 E BufferQueueProducer: [SurfaceView[UdfpsControllerOverlay]]: disconnect: not connected (req=2)",
                        "1796703841.237  2381  2381 E Surface : Surface failed to disconnect. Cleaning up internals anyway. Error -19 (NO_INIT).",
                        "1796703841.241  2381  2381 W UdfpsDisplayMode: disable | onDisabled is null",
                        "1796703841.337  1480  1663 D android.hardware.biometrics.fingerprint-service.xiaomi: onEnrollResult(fid=-414513504, gid=0, rem=14)",
                    ),
                    errorCallbacks = listOf(
                        "1796709289.713  3057  6532 I NullBinder: NullBinder for com.google.android.gms.lockbox.service.START triggering remote TransactionTooLargeException due to Service without Chimera impl, calling uid: 10253, calling pid: 5251",
                        "1796709289.714  5251  5324 E JavaBinder: !!! FAILED BINDER TRANSACTION !!!  (parcel size = 408)",
                        "1796709289.715  5251  5324 W GmsClient: android.os.DeadObjectException: Transaction failed on small parcel; remote process probably died, but this could also be caused by running out of binder buffer space",
                        "1796709294.764  1627 11976 W ActivityManager: pid 5251 com.google.android.gms sent binder code 46 with flags 0 and got error -2147483646",
                        "1796704818.829  1480  1663 E [GF_HAL][CaEntry]: [sendCommand] QSEE TEE execute command failed.",
                        "1796703840.949 29485 29485 E FingerprintCallback: sendUdfpsPointerDown, callback null",
                        "1796703841.237  2381  2381 E BufferQueueProducer: [SurfaceView[UdfpsControllerOverlay]]: disconnect: not connected (req=2)",
                        "1796703841.237  2381  2381 E Surface : Surface failed to disconnect. Cleaning up internals anyway. Error -19 (NO_INIT).",
                        "1796703841.241  2381  2381 W UdfpsDisplayMode: disable | onDisabled is null",
                    ),
                    binderErrorBreakdown = listOf(
                        "1796703835.776  3057  4268 I libbinder.IPCThreadState: oneway function results for code 1 on binder at 0xb400007d1805c020 will be dropped but finished with status UNKNOWN_TRANSACTION and reply parcel size 80",
                        "1796709289.715  5251  5324 W GmsClient: android.os.DeadObjectException: Transaction failed on small parcel; remote process probably died, but this could also be caused by running out of binder buffer space",
                        "1796709294.764  1627 11976 W ActivityManager: pid 5251 com.google.android.gms sent binder code 46 with flags 0 and got error -2147483646",
                        "1796703840.949 29485 29485 E FingerprintCallback: sendUdfpsPointerDown, callback null",
                    ),
                    resolvedPids = mapOf(
                        "1627" to "system_server",
                        "3057" to "com.google.android.gms.persistent",
                        "5251" to "com.google.android.gms",
                        "29485" to "com.android.settings",
                        "2381" to "com.android.systemui",
                        "1480" to "android.hardware.biometrics.fingerprint-service.xiaomi",
                    ),
                    preEnrollFingerprintDumpsys = """{"prints":[{"id":0,"count":2}]}""",
                    postEnrollFingerprintDumpsys = """{"prints":[{"id":0,"count":3}]}""",
                ),
            )
        }

        val report = FodCausalAnalyzer().analyze(workingTucana)
        assertFalse(report.firstBreakpoint.breakpointDetected)
        assertTrue(report.causalPipelineStages.all { it.status == "PASS" })
        assertEquals("FOD_CHAIN_OPERATIONAL", report.executiveSummary.overallStatus)
        assertEquals("PARTIAL_ENROLLED", report.executiveSummary.enrollmentOutcome)
        assertTrue(report.vendorVsGsiContractGaps.isEmpty())
        assertTrue(report.hypothesesRanked.none { it.id == "HYP_UDFPS_CALLBACK_NULL" || it.id == "HYP_SELINUX_GSI_POLICY" })
        assertTrue(report.gsiMinimalPatchRecommendations.none { it.id == "PATCH_GSI_SEPOLICY_SYSTEM_EXT" })
        assertEquals("540|1810|95", report.verifiedFacts.first { it.id == "FACT_UDFPS_CONFIG" }.observedValue)
    }

    @Test
    fun `dynamic tracer binder filter excludes GMS Lockbox and JavaBinder noise while keeping real FOD binder failures`() {
        val pids = mapOf(
            "1627" to "system_server",
            "3057" to "com.google.android.gms.persistent",
            "5251" to "com.google.android.gms",
            "2381" to "com.android.systemui",
            "18652" to "com.android.settings",
        )
        assertFalse(
            DynamicEnrollmentTracer.isFodRelevantBinderLine(
                "1796709289.713  3057  6532 I NullBinder: NullBinder for com.google.android.gms.lockbox.service.START triggering remote TransactionTooLargeException",
                pids,
            )
        )
        assertFalse(
            DynamicEnrollmentTracer.isFodRelevantBinderLine(
                "1796709289.714  5251  5324 E JavaBinder: !!! FAILED BINDER TRANSACTION !!!  (parcel size = 408)",
                pids,
            )
        )
        assertFalse(
            DynamicEnrollmentTracer.isFodRelevantBinderLine(
                "1796709289.715  5251  5324 W GmsClient: android.os.DeadObjectException: Transaction failed on small parcel",
                pids,
            )
        )
        assertFalse(
            DynamicEnrollmentTracer.isFodRelevantBinderLine(
                "1796709294.764  1627 11976 W ActivityManager: pid 5251 com.google.android.gms sent binder code 46 with flags 0 and got error -2147483646",
                pids,
            )
        )
        assertTrue(
            DynamicEnrollmentTracer.isFodRelevantBinderLine(
                "1796709290.003 18652 18652 E FingerprintCallback: sendUdfpsPointerDown, callback null",
                pids,
            )
        )
        assertTrue(
            DynamicEnrollmentTracer.isFodRelevantBinderLine(
                "1796709290.100  1627  2291 W FingerprintService: android.os.DeadObjectException",
                pids,
            )
        )
        assertTrue(
            DynamicEnrollmentTracer.isFodRelevantBinderLine(
                "1796709290.200  2381  2381 E JavaBinder: !!! FAILED BINDER TRANSACTION !!!",
                pids,
            )
        )
    }

    @Test
    fun `causal analyzer fails stage 6 cleanly when QSEE TEE execute command fails without progress or retry hint`() {
        val teeBroken = baseAnalysis(
            missingLibs = emptyList(),
            touchEvents = listOf(
                TouchEventSample("10.100", "/dev/input/event4", "EV_KEY", "BTN_TOUCH", "DOWN", "BTN_TOUCH=DOWN")
            ),
            hbmChanged = true,
            enrollCallbacks = listOf(
                "1796704818.829  1480  1663 E [GF_HAL][CaEntry]: [sendCommand] QSEE TEE execute command failed.",
            ),
        ).let { base ->
            base.copy(
                dynamicEnrollmentTrace = base.dynamicEnrollmentTrace.copy(
                    logcatMatchedLines = listOf(
                        "1796704818.100  1627  2291 D BiometricScheduler: [Started] {[33] com.android.server.biometrics.sensors.fingerprint.aidl.FingerprintEnrollClient}",
                        "1796704818.829  1480  1663 E [GF_HAL][CaEntry]: [sendCommand] QSEE TEE execute command failed.",
                    ),
                    errorCallbacks = listOf(
                        "1796704818.829  1480  1663 E [GF_HAL][CaEntry]: [sendCommand] QSEE TEE execute command failed.",
                    ),
                    challengeEvents = listOf("generateChallenge"),
                    preEnrollFingerprintDumpsys = """{"prints":[{"id":0,"count":2}]}""",
                    postEnrollFingerprintDumpsys = """{"prints":[{"id":0,"count":2}]}""",
                ),
            )
        }

        val report = FodCausalAnalyzer().analyze(teeBroken)
        val stage6 = report.causalPipelineStages.first { it.stageId == "STAGE_6_TEE_CHALLENGE_AND_HAL_ENROLL" }
        assertTrue(report.firstBreakpoint.breakpointDetected)
        assertEquals("STAGE_6_TEE_CHALLENGE_AND_HAL_ENROLL", report.firstBreakpoint.stageId)
        assertEquals("FAIL", stage6.status)
        assertTrue(stage6.observation.contains("QSEE TEE execute command failed"))
        assertEquals("FAILED_WITH_CALLBACK_ERROR", report.executiveSummary.enrollmentOutcome)
    }

    private fun baseAnalysis(
        missingLibs: List<MissingElfDependency>,
        touchEvents: List<TouchEventSample>,
        hbmChanged: Boolean,
        enrollCallbacks: List<String>,
    ): FodSystemAnalysis {
        return FodSystemAnalysis(
            metadata = AnalysisMetadata(
                generatedAtIso = "2026-12-06T19:25:00Z",
                analysisDurationMs = 1200L,
                appVersionName = "1.0",
                appVersionCode = 1L,
                rootGranted = true,
                rootIdOutput = "uid=0(root)",
                suBinaryPath = "/system/bin/su",
                deviceManufacturer = "TestOEM",
                deviceModel = "FodPhone",
                deviceCodename = "fodphone",
                socPlatform = "taro",
                androidRelease = "15",
                androidSdk = 35,
                securityPatch = "2026-10-05",
                buildFingerprint = "aosp_gsi-userdebug",
                vendorBuildFingerprint = "oem-vendor-fp",
                kernelVersion = "5.10.0",
                supportedAbis = listOf("arm64-v8a"),
                isGsiDetected = true,
                gsiIndicators = listOf("ro.product.system.name=aosp_arm64"),
                trebleEnabled = true,
                vndkVersion = "33",
            ),
            systemProperties = SystemPropertiesInventory(
                biometricProps = emptyMap(),
                fingerprintProps = mapOf("ro.hardware.fingerprint" to "goodix"),
                fodUdfpsProps = mapOf("persist.sys.phh.fod.xiaomi" to "true"),
                displayHbmProps = emptyMap(),
                aodDozeProps = emptyMap(),
                vendorTrebleProps = mapOf("ro.vndk.version" to "33"),
                teeProps = emptyMap(),
                matchedRawCount = 3,
            ),
            udfpsAndSensor = UdfpsAndSensorConfig(
                biometricManagerStatus = "hardwareDetected=true",
                hasFingerprintFeature = true,
                hasBiometricsFeature = true,
                sensorTypeInferred = "UDFPS_OPTICAL",
                udfpsSensorLocations = listOf(UdfpsLocationEntry("dumpsys", "0", 540, 2100, 105, "540,2100,105")),
                frameworkResUdfpsConfigs = mapOf("line_0" to "config_udfps"),
                systemUiUdfpsConfigs = mapOf("line_0" to "udfps_overlay"),
                dumpsysFingerprintRaw = "SensorLocationInternal(540, 2100, 105)",
                dumpsysBiometricRaw = "UDFPS_OPTICAL",
            ),
            halVintfBinder = HalVintfAndBinderInventory(
                hidlInterfaces = listOf(HalInterfaceEntry("android.hardware.biometrics.fingerprint@2.1::IBiometricsFingerprint/default", "hwbinder", "alive", "812", "alive")),
                aidlServices = emptyList(),
                vintfFiles = emptyList(),
                biometricAndDisplayProcesses = listOf(ProcessEntry("system", "812", "1", "u:r:hal_fingerprint_default:s0", "android.hardware.biometrics.fingerprint@2.1-service")),
                binderServiceListMatched = listOf("fingerprint"),
            ),
            nativeBinariesElf = NativeBinariesAndElfAudit(
                discoveredBinaries = emptyList(),
                discoveredLibraries = emptyList(),
                elfAudits = emptyList(),
                missingDependenciesSummary = missingLibs,
            ),
            packagesOverlaysInit = PackagesOverlaysAndInitRc(
                biometricRelatedPackages = listOf(PackageEntry("com.android.systemui", "/system_ext/priv-app/SystemUI/SystemUI.apk", "15", "35", true, true)),
                overlayListMatched = listOf("[x] com.android.systemui.udfps"),
                fodXmlFiles = emptyList(),
                initRcFiles = emptyList(),
            ),
            selinuxPermissions = SelinuxAndPermissionsInventory(
                selinuxEnforceMode = "Enforcing",
                avcDenialsMatched = emptyList(),
                sysfsAndDevLabels = emptyList(),
                privappPermissionsMatched = emptyList(),
                hardwarePermissionsXml = emptyList(),
            ),
            displayHbmPowerAod = DisplayHbmPowerAndAodInventory(
                screenResolutionPx = "1080x2400",
                screenDensityDpi = 420,
                refreshRateHz = 120f,
                hbmAndFodSysfsNodes = listOf(SysfsNodeSnapshot("/sys/class/drm/card0-DSI-1/hbm", true, "0", "-rw-r--r--", "u:object_r:sysfs:s0", null)),
                backlightNodes = emptyList(),
                drmDisplayNodes = emptyList(),
                aodAndDozeSettings = emptyMap(),
                dumpsysDisplayExcerpt = "",
                dumpsysSurfaceFlingerExcerpt = "",
                dumpsysPowerExcerpt = "",
            ),
            dynamicEnrollmentTrace = DynamicEnrollmentTrace(
                enrollmentAttempted = true,
                enrollmentLaunchMethod = "ACTION_BIOMETRIC_ENROLL",
                enrollmentLaunchSuccess = true,
                captureStartIso = "2026-12-06T19:24:40Z",
                captureEndIso = "2026-12-06T19:24:55Z",
                captureDurationMs = 15000L,
                inputDevicesRaw = "touchscreen",
                touchEventsCaptured = touchEvents,
                hbmSysfsTimeline = listOf(SysfsTimelineSample(300L, "/sys/class/drm/card0-DSI-1/hbm", if (hbmChanged) "1" else "0", hbmChanged)),
                logcatMatchedLines = if (hbmChanged) listOf("onEnrollResult remaining=0", "HBM enabled", "generateChallenge") else emptyList(),
                dmesgDeltaMatchedLines = emptyList(),
                preEnrollFingerprintDumpsys = "",
                postEnrollFingerprintDumpsys = "",
                challengeEvents = if (hbmChanged) listOf("generateChallenge") else emptyList(),
                enrollCallbacks = enrollCallbacks,
                errorCallbacks = emptyList(),
            ),
            collectorExecutionLog = listOf(
                CollectorExecutionEntry("getprop_all", "VERIFIED", "getprop", 20L, 0, null),
            ),
        )
    }

    private fun buildSyntheticElf64(soname: String, needed: List<String>): ByteArray {
        val strTabBuilder = ByteArray(256)
        var cursor = 1
        fun putStr(s: String): Long {
            val idx = cursor.toLong()
            val b = s.toByteArray(Charsets.UTF_8)
            System.arraycopy(b, 0, strTabBuilder, cursor, b.size)
            cursor += b.size + 1
            return idx
        }

        val sonameOff = putStr(soname)
        val neededOffs = needed.map { putStr(it) }

        val ehdrSize = 64
        val dynEntryCount = neededOffs.size + 2 // SONAME + NEEDED... + DT_NULL
        val dynSize = dynEntryCount * 16
        val dynOff = ehdrSize
        val strOff = dynOff + dynSize
        val shOff = strOff + cursor
        val shSize = 64 * 3 // null, .dynamic, .dynstr

        val total = ByteArray(shOff + shSize)
        val buf = ByteBuffer.wrap(total).order(ByteOrder.LITTLE_ENDIAN)

        // ELF header
        total[0] = 0x7F
        total[1] = 'E'.code.toByte()
        total[2] = 'L'.code.toByte()
        total[3] = 'F'.code.toByte()
        total[4] = 2 // ELFCLASS64
        total[5] = 1 // ELFDATA2LSB
        total[6] = 1 // EV_CURRENT
        buf.putShort(16, 3) // ET_DYN
        buf.putShort(18, 183.toShort()) // EM_AARCH64
        buf.putLong(40, shOff.toLong()) // e_shoff
        buf.putShort(58, 64) // e_shentsize
        buf.putShort(60, 3) // e_shnum

        // .dynamic entries
        var dPos = dynOff
        buf.putLong(dPos, 14L); buf.putLong(dPos + 8, sonameOff); dPos += 16 // DT_SONAME
        for (nOff in neededOffs) {
            buf.putLong(dPos, 1L); buf.putLong(dPos + 8, nOff); dPos += 16 // DT_NEEDED
        }
        buf.putLong(dPos, 0L); buf.putLong(dPos + 8, 0L) // DT_NULL

        // .dynstr bytes
        System.arraycopy(strTabBuilder, 0, total, strOff, cursor)

        // Section 1: SHT_DYNAMIC (type=6), sh_link=2
        val sh1 = shOff + 64
        buf.putInt(sh1 + 4, 6)
        buf.putLong(sh1 + 24, dynOff.toLong())
        buf.putLong(sh1 + 32, dynSize.toLong())
        buf.putInt(sh1 + 40, 2)

        // Section 2: SHT_STRTAB (type=3)
        val sh2 = shOff + 128
        buf.putInt(sh2 + 4, 3)
        buf.putLong(sh2 + 24, strOff.toLong())
        buf.putLong(sh2 + 32, cursor.toLong())

        return total
    }

    private class FakeRunner : CommandRunner {
        override suspend fun checkRootAccess() = RootCheckResult(true, "uid=0", "/system/bin/su")
        override suspend fun execRoot(command: String, timeoutMs: Long) = CommandResult(0, "", "", 1L)
        override suspend fun execShell(command: String, timeoutMs: Long) = CommandResult(0, "", "", 1L)
        override suspend fun readFileBytesRoot(path: String, maxBytes: Int): ByteArray? = null
        override suspend fun startLiveCapture(captureDir: File): LiveCaptureHandle? = null
        override suspend fun exportJsonToSdcard(fileName: String, content: String) =
            ExportFileResult(true, "/sdcard/FODANALYSER/$fileName", true, null)
    }
}
