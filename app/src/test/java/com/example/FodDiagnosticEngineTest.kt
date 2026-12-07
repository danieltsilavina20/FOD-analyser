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
        assertTrue(analysisJson.contains("\"schema_version\": \"1.0.0\""))
        assertTrue(analysisJson.contains("\"document_type\": \"fod_system_analysis\""))
        assertTrue(reportJson.contains("\"schema_version\": \"1.0.0\""))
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
