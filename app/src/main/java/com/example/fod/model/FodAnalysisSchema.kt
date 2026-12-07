package com.example.fod.model

import com.squareup.moshi.Json
import com.squareup.moshi.JsonClass

@JsonClass(generateAdapter = true)
data class FodSystemAnalysis(
    @Json(name = "schema_version") val schemaVersion: String = SCHEMA_VERSION,
    @Json(name = "document_type") val documentType: String = "fod_system_analysis",
    @Json(name = "metadata") val metadata: AnalysisMetadata,
    @Json(name = "system_properties") val systemProperties: SystemPropertiesInventory,
    @Json(name = "udfps_and_sensor") val udfpsAndSensor: UdfpsAndSensorConfig,
    @Json(name = "hal_vintf_binder") val halVintfBinder: HalVintfAndBinderInventory,
    @Json(name = "native_binaries_elf") val nativeBinariesElf: NativeBinariesAndElfAudit,
    @Json(name = "packages_overlays_init") val packagesOverlaysInit: PackagesOverlaysAndInitRc,
    @Json(name = "selinux_permissions") val selinuxPermissions: SelinuxAndPermissionsInventory,
    @Json(name = "display_hbm_power_aod") val displayHbmPowerAod: DisplayHbmPowerAndAodInventory,
    @Json(name = "dynamic_enrollment_trace") val dynamicEnrollmentTrace: DynamicEnrollmentTrace,
    @Json(name = "collector_execution_log") val collectorExecutionLog: List<CollectorExecutionEntry>,
    @Json(name = "proprietary_extension_audit") val proprietaryExtensionAudit: ProprietaryExtensionAudit? = null,
    @Json(name = "tee_detailed_audit") val teeDetailedAudit: TeeDetailedAudit? = null,
) {
    companion object {
        const val SCHEMA_VERSION = "1.1.0"
    }
}

@JsonClass(generateAdapter = true)
data class AnalysisMetadata(
    @Json(name = "generated_at_iso") val generatedAtIso: String,
    @Json(name = "analysis_duration_ms") val analysisDurationMs: Long,
    @Json(name = "app_version_name") val appVersionName: String,
    @Json(name = "app_version_code") val appVersionCode: Long,
    @Json(name = "read_only_mode") val readOnlyMode: Boolean = true,
    @Json(name = "root_granted") val rootGranted: Boolean,
    @Json(name = "root_id_output") val rootIdOutput: String,
    @Json(name = "su_binary_path") val suBinaryPath: String?,
    @Json(name = "device_manufacturer") val deviceManufacturer: String,
    @Json(name = "device_model") val deviceModel: String,
    @Json(name = "device_codename") val deviceCodename: String,
    @Json(name = "soc_platform") val socPlatform: String,
    @Json(name = "android_release") val androidRelease: String,
    @Json(name = "android_sdk") val androidSdk: Int,
    @Json(name = "security_patch") val securityPatch: String,
    @Json(name = "build_fingerprint") val buildFingerprint: String,
    @Json(name = "vendor_build_fingerprint") val vendorBuildFingerprint: String?,
    @Json(name = "kernel_version") val kernelVersion: String,
    @Json(name = "supported_abis") val supportedAbis: List<String>,
    @Json(name = "is_gsi_detected") val isGsiDetected: Boolean,
    @Json(name = "gsi_indicators") val gsiIndicators: List<String>,
    @Json(name = "treble_enabled") val trebleEnabled: Boolean,
    @Json(name = "vndk_version") val vndkVersion: String?,
)

@JsonClass(generateAdapter = true)
data class SystemPropertiesInventory(
    @Json(name = "biometric_props") val biometricProps: Map<String, String>,
    @Json(name = "fingerprint_props") val fingerprintProps: Map<String, String>,
    @Json(name = "fod_udfps_props") val fodUdfpsProps: Map<String, String>,
    @Json(name = "display_hbm_props") val displayHbmProps: Map<String, String>,
    @Json(name = "aod_doze_props") val aodDozeProps: Map<String, String>,
    @Json(name = "vendor_treble_props") val vendorTrebleProps: Map<String, String>,
    @Json(name = "tee_props") val teeProps: Map<String, String>,
    @Json(name = "matched_raw_count") val matchedRawCount: Int,
)

@JsonClass(generateAdapter = true)
data class UdfpsAndSensorConfig(
    @Json(name = "biometric_manager_can_authenticate") val biometricManagerStatus: String,
    @Json(name = "has_fingerprint_feature") val hasFingerprintFeature: Boolean,
    @Json(name = "has_biometrics_feature") val hasBiometricsFeature: Boolean,
    @Json(name = "sensor_type_inferred") val sensorTypeInferred: String,
    @Json(name = "udfps_sensor_locations") val udfpsSensorLocations: List<UdfpsLocationEntry>,
    @Json(name = "framework_res_udfps_configs") val frameworkResUdfpsConfigs: Map<String, String>,
    @Json(name = "systemui_udfps_configs") val systemUiUdfpsConfigs: Map<String, String>,
    @Json(name = "dumpsys_fingerprint_raw") val dumpsysFingerprintRaw: String,
    @Json(name = "dumpsys_biometric_raw") val dumpsysBiometricRaw: String,
    @Json(name = "systemui_service_dump_excerpt") val systemUiServiceDumpExcerpt: String = "",
)

@JsonClass(generateAdapter = true)
data class UdfpsLocationEntry(
    @Json(name = "source") val source: String,
    @Json(name = "sensor_id") val sensorId: String?,
    @Json(name = "x_px") val xPx: Int?,
    @Json(name = "y_px") val yPx: Int?,
    @Json(name = "radius_px") val radiusPx: Int?,
    @Json(name = "raw_line") val rawLine: String,
)

@JsonClass(generateAdapter = true)
data class HalVintfAndBinderInventory(
    @Json(name = "hidl_interfaces") val hidlInterfaces: List<HalInterfaceEntry>,
    @Json(name = "aidl_services") val aidlServices: List<AidlServiceEntry>,
    @Json(name = "vintf_files") val vintfFiles: List<VintfFileContent>,
    @Json(name = "biometric_and_display_processes") val biometricAndDisplayProcesses: List<ProcessEntry>,
    @Json(name = "binder_service_list_matched") val binderServiceListMatched: List<String>,
    @Json(name = "hal_process_maps_and_fds") val halProcessMapsAndFds: List<HalProcessRuntimeDetail> = emptyList(),
)

@JsonClass(generateAdapter = true)
data class HalProcessRuntimeDetail(
    @Json(name = "pid") val pid: String,
    @Json(name = "process_name") val processName: String,
    @Json(name = "mapped_libraries") val mappedLibraries: List<String>,
    @Json(name = "open_file_descriptors") val openFileDescriptors: List<String>,
)

@JsonClass(generateAdapter = true)
data class HalInterfaceEntry(
    @Json(name = "interface_name") val interfaceName: String,
    @Json(name = "transport") val transport: String,
    @Json(name = "status") val status: String,
    @Json(name = "pid") val pid: String?,
    @Json(name = "raw_line") val rawLine: String,
)

@JsonClass(generateAdapter = true)
data class AidlServiceEntry(
    @Json(name = "service_name") val serviceName: String,
    @Json(name = "raw_line") val rawLine: String,
)

@JsonClass(generateAdapter = true)
data class VintfFileContent(
    @Json(name = "path") val path: String,
    @Json(name = "partition") val partition: String,
    @Json(name = "biometric_or_display_entries") val matchedXmlSnippets: List<String>,
    @Json(name = "raw_excerpt") val rawExcerpt: String,
)

@JsonClass(generateAdapter = true)
data class ProcessEntry(
    @Json(name = "uid") val uid: String,
    @Json(name = "pid") val pid: String,
    @Json(name = "ppid") val ppid: String,
    @Json(name = "selinux_context") val selinuxContext: String?,
    @Json(name = "process_name") val processName: String,
)

@JsonClass(generateAdapter = true)
data class NativeBinariesAndElfAudit(
    @Json(name = "discovered_binaries") val discoveredBinaries: List<FileMetadataEntry>,
    @Json(name = "discovered_libraries") val discoveredLibraries: List<FileMetadataEntry>,
    @Json(name = "elf_audits") val elfAudits: List<ElfBinaryAudit>,
    @Json(name = "missing_dependencies_summary") val missingDependenciesSummary: List<MissingElfDependency>,
    @Json(name = "vendor_fod_binary_strings") val vendorFodBinaryStrings: List<BinaryStringAudit> = emptyList(),
)

@JsonClass(generateAdapter = true)
data class BinaryStringAudit(
    @Json(name = "binary_path") val binaryPath: String,
    @Json(name = "sysfs_and_dev_paths") val sysfsAndDevPaths: List<String>,
    @Json(name = "property_keys") val propertyKeys: List<String>,
    @Json(name = "fod_hbm_symbols") val fodHbmSymbols: List<String>,
    @Json(name = "elf_dynsym_fod_symbols") val elfDynsymFodSymbols: List<String> = emptyList(),
)

@JsonClass(generateAdapter = true)
data class FileMetadataEntry(
    @Json(name = "path") val path: String,
    @Json(name = "partition") val partition: String,
    @Json(name = "size_bytes") val sizeBytes: Long?,
    @Json(name = "permissions") val permissions: String?,
    @Json(name = "selinux_label") val selinuxLabel: String?,
    @Json(name = "symlink_target") val symlinkTarget: String?,
)

@JsonClass(generateAdapter = true)
data class ElfBinaryAudit(
    @Json(name = "path") val path: String,
    @Json(name = "elf_valid") val elfValid: Boolean,
    @Json(name = "elf_class") val elfClass: String?,
    @Json(name = "machine") val machine: String?,
    @Json(name = "soname") val soname: String?,
    @Json(name = "runpath") val runpath: String?,
    @Json(name = "dt_needed") val dtNeeded: List<String>,
    @Json(name = "resolved_dependencies") val resolvedDependencies: Map<String, String>,
    @Json(name = "missing_dependencies") val missingDependencies: List<String>,
    @Json(name = "cross_partition_warnings") val crossPartitionWarnings: List<String>,
    @Json(name = "parse_error") val parseError: String?,
    @Json(name = "fod_dynamic_symbols") val fodDynamicSymbols: List<String> = emptyList(),
)

@JsonClass(generateAdapter = true)
data class MissingElfDependency(
    @Json(name = "binary_path") val binaryPath: String,
    @Json(name = "missing_library") val missingLibrary: String,
    @Json(name = "search_paths_checked") val searchPathsChecked: List<String>,
)

@JsonClass(generateAdapter = true)
data class PackagesOverlaysAndInitRc(
    @Json(name = "biometric_related_packages") val biometricRelatedPackages: List<PackageEntry>,
    @Json(name = "overlay_list_matched") val overlayListMatched: List<String>,
    @Json(name = "fod_xml_files") val fodXmlFiles: List<ConfigFileExcerpt>,
    @Json(name = "init_rc_files") val initRcFiles: List<ConfigFileExcerpt>,
)

@JsonClass(generateAdapter = true)
data class PackageEntry(
    @Json(name = "package_name") val packageName: String,
    @Json(name = "apk_path") val apkPath: String?,
    @Json(name = "version_name") val versionName: String?,
    @Json(name = "version_code") val versionCode: String?,
    @Json(name = "is_system") val isSystem: Boolean,
    @Json(name = "is_privileged") val isPrivileged: Boolean,
)

@JsonClass(generateAdapter = true)
data class ConfigFileExcerpt(
    @Json(name = "path") val path: String,
    @Json(name = "partition") val partition: String,
    @Json(name = "matched_lines") val matchedLines: List<String>,
    @Json(name = "raw_content_excerpt") val rawContentExcerpt: String,
)

@JsonClass(generateAdapter = true)
data class SelinuxAndPermissionsInventory(
    @Json(name = "selinux_enforce_mode") val selinuxEnforceMode: String,
    @Json(name = "avc_denials_matched") val avcDenialsMatched: List<String>,
    @Json(name = "sysfs_and_dev_labels") val sysfsAndDevLabels: List<FileMetadataEntry>,
    @Json(name = "privapp_permissions_matched") val privappPermissionsMatched: List<String>,
    @Json(name = "hardware_permissions_xml") val hardwarePermissionsXml: List<String>,
    @Json(name = "avc_denials_all_count") val avcDenialsAllCount: Int = 0,
    @Json(name = "avc_denials_all_sample") val avcDenialsAllSample: List<String> = emptyList(),
    @Json(name = "parsed_avc_denials") val parsedAvcDenials: List<ParsedAvcDenial> = emptyList(),
    @Json(name = "context_mappings_matched") val contextMappingsMatched: List<String> = emptyList(),
)

@JsonClass(generateAdapter = true)
data class ParsedAvcDenial(
    @Json(name = "raw_line") val rawLine: String,
    @Json(name = "source_buffer") val sourceBuffer: String,
    @Json(name = "comm") val comm: String?,
    @Json(name = "pid") val pid: String?,
    @Json(name = "scontext") val scontext: String,
    @Json(name = "tcontext") val tcontext: String,
    @Json(name = "tclass") val tclass: String,
    @Json(name = "permissions") val permissions: List<String>,
    @Json(name = "target_name") val targetName: String?,
    @Json(name = "dev") val dev: String?,
    @Json(name = "permissive") val permissive: Boolean,
    @Json(name = "is_fod_tee_display_critical") val isFodTeeDisplayCritical: Boolean,
)

@JsonClass(generateAdapter = true)
data class DisplayHbmPowerAndAodInventory(
    @Json(name = "screen_resolution_px") val screenResolutionPx: String,
    @Json(name = "screen_density_dpi") val screenDensityDpi: Int,
    @Json(name = "refresh_rate_hz") val refreshRateHz: Float,
    @Json(name = "hbm_and_fod_sysfs_nodes") val hbmAndFodSysfsNodes: List<SysfsNodeSnapshot>,
    @Json(name = "backlight_nodes") val backlightNodes: List<SysfsNodeSnapshot>,
    @Json(name = "drm_display_nodes") val drmDisplayNodes: List<SysfsNodeSnapshot>,
    @Json(name = "aod_and_doze_settings") val aodAndDozeSettings: Map<String, String>,
    @Json(name = "dumpsys_display_excerpt") val dumpsysDisplayExcerpt: String,
    @Json(name = "dumpsys_surfaceflinger_excerpt") val dumpsysSurfaceFlingerExcerpt: String,
    @Json(name = "dumpsys_power_excerpt") val dumpsysPowerExcerpt: String,
    @Json(name = "probed_prop_sysfs_targets") val probedPropSysfsTargets: List<SysfsNodeSnapshot> = emptyList(),
)

@JsonClass(generateAdapter = true)
data class SysfsNodeSnapshot(
    @Json(name = "path") val path: String,
    @Json(name = "readable") val readable: Boolean,
    @Json(name = "value") val value: String?,
    @Json(name = "permissions") val permissions: String?,
    @Json(name = "selinux_label") val selinuxLabel: String?,
    @Json(name = "error") val error: String?,
)

@JsonClass(generateAdapter = true)
data class ProprietaryExtensionAudit(
    @Json(name = "prop_target_path_checks") val propTargetPathChecks: List<PropTargetCheck> = emptyList(),
    @Json(name = "active_rro_apks_inspected") val activeRroApksInspected: List<OverlayApkInspection> = emptyList(),
    @Json(name = "settings_and_systemui_fod_clues") val settingsAndSystemUiFodClues: List<String> = emptyList(),
    @Json(name = "vendor_extension_interfaces") val vendorExtensionInterfaces: List<String> = emptyList(),
)

@JsonClass(generateAdapter = true)
data class PropTargetCheck(
    @Json(name = "property_key") val propertyKey: String,
    @Json(name = "configured_path") val configuredPath: String,
    @Json(name = "exists") val exists: Boolean,
    @Json(name = "readable") val readable: Boolean,
    @Json(name = "value_or_error") val valueOrError: String?,
)

@JsonClass(generateAdapter = true)
data class OverlayApkInspection(
    @Json(name = "package_or_target") val packageOrTarget: String,
    @Json(name = "apk_path") val apkPath: String,
    @Json(name = "matched_arsc_keys") val matchedArscKeys: List<String>,
)

@JsonClass(generateAdapter = true)
data class TeeDetailedAudit(
    @Json(name = "persist_mounts") val persistMounts: List<String> = emptyList(),
    @Json(name = "persist_and_vendor_labels") val persistAndVendorLabels: List<FileMetadataEntry> = emptyList(),
    @Json(name = "aidl_fingerprint_service_dump") val aidlFingerprintServiceDump: String = "",
    @Json(name = "tee_dmesg_and_logcat_lines") val teeDmesgAndLogcatLines: List<String> = emptyList(),
    @Json(name = "qsee_and_keymaster_processes") val qseeAndKeymasterProcesses: List<ProcessEntry> = emptyList(),
)

@JsonClass(generateAdapter = true)
data class DynamicEnrollmentTrace(
    @Json(name = "enrollment_attempted") val enrollmentAttempted: Boolean,
    @Json(name = "enrollment_launch_method") val enrollmentLaunchMethod: String,
    @Json(name = "enrollment_launch_success") val enrollmentLaunchSuccess: Boolean,
    @Json(name = "capture_start_iso") val captureStartIso: String,
    @Json(name = "capture_end_iso") val captureEndIso: String,
    @Json(name = "capture_duration_ms") val captureDurationMs: Long,
    @Json(name = "input_devices_raw") val inputDevicesRaw: String,
    @Json(name = "touch_events_captured") val touchEventsCaptured: List<TouchEventSample>,
    @Json(name = "hbm_sysfs_timeline") val hbmSysfsTimeline: List<SysfsTimelineSample>,
    @Json(name = "logcat_matched_lines") val logcatMatchedLines: List<String>,
    @Json(name = "dmesg_delta_matched_lines") val dmesgDeltaMatchedLines: List<String>,
    @Json(name = "pre_enroll_fingerprint_dumpsys") val preEnrollFingerprintDumpsys: String,
    @Json(name = "post_enroll_fingerprint_dumpsys") val postEnrollFingerprintDumpsys: String,
    @Json(name = "challenge_events") val challengeEvents: List<String>,
    @Json(name = "enroll_callbacks") val enrollCallbacks: List<String>,
    @Json(name = "error_callbacks") val errorCallbacks: List<String>,
    @Json(name = "during_enroll_display_dump") val duringEnrollDisplayDump: String = "",
    @Json(name = "during_enroll_surfaceflinger_dump") val duringEnrollSurfaceFlingerDump: String = "",
    @Json(name = "resolved_pids") val resolvedPids: Map<String, String> = emptyMap(),
    @Json(name = "enrollment_progress_steps") val enrollmentProgressSteps: List<String> = emptyList(),
    @Json(name = "binder_error_breakdown") val binderErrorBreakdown: List<String> = emptyList(),
    @Json(name = "event_logs_matched") val eventLogsMatched: List<String> = emptyList(),
)

@JsonClass(generateAdapter = true)
data class TouchEventSample(
    @Json(name = "timestamp_sec") val timestampSec: String,
    @Json(name = "device") val device: String,
    @Json(name = "event_type") val eventType: String,
    @Json(name = "code") val code: String,
    @Json(name = "value") val value: String,
    @Json(name = "raw_line") val rawLine: String,
)

@JsonClass(generateAdapter = true)
data class SysfsTimelineSample(
    @Json(name = "offset_ms") val offsetMs: Long,
    @Json(name = "path") val path: String,
    @Json(name = "value") val value: String,
    @Json(name = "changed_from_baseline") val changedFromBaseline: Boolean,
)

@JsonClass(generateAdapter = true)
data class CollectorExecutionEntry(
    @Json(name = "collector_id") val collectorId: String,
    @Json(name = "status") val status: String,
    @Json(name = "command_or_source") val commandOrSource: String,
    @Json(name = "duration_ms") val durationMs: Long,
    @Json(name = "exit_code") val exitCode: Int?,
    @Json(name = "note") val note: String?,
)
