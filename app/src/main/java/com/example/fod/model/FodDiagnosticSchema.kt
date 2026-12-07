package com.example.fod.model

import com.squareup.moshi.Json
import com.squareup.moshi.JsonClass

@JsonClass(generateAdapter = true)
data class FodDiagnosticReport(
    @Json(name = "schema_version") val schemaVersion: String = SCHEMA_VERSION,
    @Json(name = "document_type") val documentType: String = "fod_diagnostic_report",
    @Json(name = "metadata") val metadata: DiagnosticMetadata,
    @Json(name = "executive_summary") val executiveSummary: ExecutiveSummary,
    @Json(name = "causal_pipeline_stages") val causalPipelineStages: List<CausalStageResult>,
    @Json(name = "first_breakpoint") val firstBreakpoint: FirstBreakpointAnalysis,
    @Json(name = "chronological_timeline") val chronologicalTimeline: List<TimelineEvent>,
    @Json(name = "verified_facts") val verifiedFacts: List<VerifiedFact>,
    @Json(name = "inaccessible_information") val inaccessibleInformation: List<InaccessibleItem>,
    @Json(name = "anomalies_and_dependencies") val anomaliesAndDependencies: List<ComponentAnomaly>,
    @Json(name = "hypotheses_ranked") val hypothesesRanked: List<RankedHypothesis>,
    @Json(name = "gsi_minimal_patch_recommendations") val gsiMinimalPatchRecommendations: List<GsiPatchRecommendation>,
    @Json(name = "comparison_signature") val comparisonSignature: ComparisonSignature,
) {
    companion object {
        const val SCHEMA_VERSION = "1.0.0"
    }
}

enum class EpistemicStatus {
    VERIFIED_FACT,
    HYPOTHESIS,
    INACCESSIBLE,
}

@JsonClass(generateAdapter = true)
data class DiagnosticMetadata(
    @Json(name = "generated_at_iso") val generatedAtIso: String,
    @Json(name = "system_analysis_schema_version") val systemAnalysisSchemaVersion: String,
    @Json(name = "device_model") val deviceModel: String,
    @Json(name = "android_release") val androidRelease: String,
    @Json(name = "android_sdk") val androidSdk: Int,
    @Json(name = "rom_classification") val romClassification: String,
    @Json(name = "root_available") val rootAvailable: Boolean,
)

@JsonClass(generateAdapter = true)
data class ExecutiveSummary(
    @Json(name = "overall_status") val overallStatus: String,
    @Json(name = "completeness_score_percent") val completenessScorePercent: Int,
    @Json(name = "enrollment_attempted") val enrollmentAttempted: Boolean,
    @Json(name = "enrollment_outcome") val enrollmentOutcome: String,
    @Json(name = "summary_fr") val summaryFr: String,
)

@JsonClass(generateAdapter = true)
data class CausalStageResult(
    @Json(name = "stage_index") val stageIndex: Int,
    @Json(name = "stage_id") val stageId: String,
    @Json(name = "layer") val layer: String,
    @Json(name = "status") val status: String,
    @Json(name = "epistemic_status") val epistemicStatus: EpistemicStatus,
    @Json(name = "observation") val observation: String,
    @Json(name = "evidence_refs") val evidenceRefs: List<String>,
)

@JsonClass(generateAdapter = true)
data class FirstBreakpointAnalysis(
    @Json(name = "breakpoint_detected") val breakpointDetected: Boolean,
    @Json(name = "stage_id") val stageId: String,
    @Json(name = "layer") val layer: String,
    @Json(name = "expected_transition") val expectedTransition: String,
    @Json(name = "observed_state") val observedState: String,
    @Json(name = "delta_ms_from_enroll_start") val deltaMsFromEnrollStart: Long?,
    @Json(name = "epistemic_status") val epistemicStatus: EpistemicStatus,
    @Json(name = "root_cause_summary") val rootCauseSummary: String,
    @Json(name = "evidence_refs") val evidenceRefs: List<String>,
)

@JsonClass(generateAdapter = true)
data class TimelineEvent(
    @Json(name = "sequence_index") val sequenceIndex: Int,
    @Json(name = "relative_ms") val relativeMs: Long?,
    @Json(name = "raw_timestamp") val rawTimestamp: String,
    @Json(name = "source_buffer") val sourceBuffer: String,
    @Json(name = "layer") val layer: String,
    @Json(name = "stage_tag") val stageTag: String,
    @Json(name = "severity") val severity: String,
    @Json(name = "is_key_transition") val isKeyTransition: Boolean,
    @Json(name = "message") val message: String,
)

@JsonClass(generateAdapter = true)
data class VerifiedFact(
    @Json(name = "id") val id: String,
    @Json(name = "category") val category: String,
    @Json(name = "statement") val statement: String,
    @Json(name = "exact_path_or_key") val exactPathOrKey: String,
    @Json(name = "observed_value") val observedValue: String,
    @Json(name = "evidence_ref") val evidenceRef: String,
)

@JsonClass(generateAdapter = true)
data class InaccessibleItem(
    @Json(name = "id") val id: String,
    @Json(name = "target") val target: String,
    @Json(name = "collector_id") val collectorId: String,
    @Json(name = "reason") val reason: String,
    @Json(name = "impact_on_diagnostic") val impactOnDiagnostic: String,
)

@JsonClass(generateAdapter = true)
data class ComponentAnomaly(
    @Json(name = "id") val id: String,
    @Json(name = "component") val component: String,
    @Json(name = "anomaly_type") val anomalyType: String,
    @Json(name = "severity") val severity: String,
    @Json(name = "epistemic_status") val epistemicStatus: EpistemicStatus,
    @Json(name = "details") val details: String,
    @Json(name = "evidence_refs") val evidenceRefs: List<String>,
)

@JsonClass(generateAdapter = true)
data class RankedHypothesis(
    @Json(name = "id") val id: String,
    @Json(name = "rank") val rank: Int,
    @Json(name = "confidence_score") val confidenceScore: Double,
    @Json(name = "epistemic_status") val epistemicStatus: EpistemicStatus = EpistemicStatus.HYPOTHESIS,
    @Json(name = "title") val title: String,
    @Json(name = "explanation") val explanation: String,
    @Json(name = "supporting_evidence") val supportingEvidence: List<String>,
    @Json(name = "contradicting_evidence") val contradictingEvidence: List<String>,
    @Json(name = "verification_command") val verificationCommand: String,
)

@JsonClass(generateAdapter = true)
data class GsiPatchRecommendation(
    @Json(name = "id") val id: String,
    @Json(name = "priority") val priority: String,
    @Json(name = "target_partition_scope") val targetPartitionScope: String,
    @Json(name = "requires_vendor_or_boot_modification") val requiresVendorOrBootModification: Boolean = false,
    @Json(name = "title") val title: String,
    @Json(name = "rationale") val rationale: String,
    @Json(name = "patch_type") val patchType: String,
    @Json(name = "exact_target") val exactTarget: String,
    @Json(name = "proposed_change") val proposedChange: String,
    @Json(name = "verification_steps") val verificationSteps: List<String>,
)

@JsonClass(generateAdapter = true)
data class ComparisonSignature(
    @Json(name = "rom_classification") val romClassification: String,
    @Json(name = "android_sdk") val androidSdk: Int,
    @Json(name = "vndk_version") val vndkVersion: String?,
    @Json(name = "hal_interfaces") val halInterfaces: List<String>,
    @Json(name = "aidl_services") val aidlServices: List<String>,
    @Json(name = "sensor_type_inferred") val sensorTypeInferred: String,
    @Json(name = "udfps_coordinates") val udfpsCoordinates: List<String>,
    @Json(name = "missing_elf_libraries") val missingElfLibraries: List<String>,
    @Json(name = "hbm_sysfs_paths") val hbmSysfsPaths: List<String>,
    @Json(name = "active_overlays") val activeOverlays: List<String>,
    @Json(name = "avc_denials_count") val avcDenialsCount: Int,
    @Json(name = "key_properties") val keyProperties: Map<String, String>,
    @Json(name = "stages_passed") val stagesPassed: List<String>,
    @Json(name = "first_breakpoint_stage") val firstBreakpointStage: String,
)
