package com.example.fod.analyzer

import com.example.fod.collector.DynamicEnrollmentTracer
import com.example.fod.collector.StaticSystemCollector
import com.example.fod.model.CausalStageResult
import com.example.fod.model.ComparisonSignature
import com.example.fod.model.ComponentAnomaly
import com.example.fod.model.CorrelatedTouchEvent
import com.example.fod.model.CrossRomComparisonResult
import com.example.fod.model.DiagnosticMetadata
import com.example.fod.model.DynamicEnrollmentTrace
import com.example.fod.model.EpistemicStatus
import com.example.fod.model.ExecutiveSummary
import com.example.fod.model.FingerDownCausalTrace
import com.example.fod.model.FirstBreakpointAnalysis
import com.example.fod.model.FodDiagnosticReport
import com.example.fod.model.FodSystemAnalysis
import com.example.fod.model.GsiPatchRecommendation
import com.example.fod.model.InaccessibleItem
import com.example.fod.model.RankedHypothesis
import com.example.fod.model.SynthesizedCilRule
import com.example.fod.model.TimelineEvent
import com.example.fod.model.VendorVsGsiContractGap
import com.example.fod.model.VerifiedFact
import com.example.fod.root.SuCommandRunner
import kotlin.math.roundToLong

/**
 * Deterministic 100% offline causal inference engine for FOD / UDFPS diagnostics.
 * Separates VERIFIED_FACT, HYPOTHESIS, and INACCESSIBLE items, synthesizes CIL rules,
 * computes a Finger-Down Causal Trace, and optionally diffs against a working reference ROM.
 */
class FodCausalAnalyzer {

    fun analyze(
        analysis: FodSystemAnalysis,
        referenceAnalysis: FodSystemAnalysis? = null,
    ): FodDiagnosticReport {
        val verifiedFacts = mutableListOf<VerifiedFact>()
        val inaccessibleItems = mutableListOf<InaccessibleItem>()
        val anomalies = mutableListOf<ComponentAnomaly>()
        val hypotheses = mutableListOf<RankedHypothesis>()
        val patches = mutableListOf<GsiPatchRecommendation>()

        // 1. Collect Inaccessible Items transparently from collector log & unreadable sysfs
        analysis.collectorExecutionLog.filter { it.status == "INACCESSIBLE" }.forEachIndexed { idx, entry ->
            inaccessibleItems.add(
                InaccessibleItem(
                    id = "INACC_${idx + 1}",
                    target = entry.commandOrSource,
                    collectorId = entry.collectorId,
                    reason = entry.note ?: "Exit code ${entry.exitCode}",
                    impactOnDiagnostic = "Visibilité réduite sur ${entry.collectorId} ; certaines conclusions restent des hypothèses.",
                )
            )
        }
        analysis.displayHbmPowerAod.hbmAndFodSysfsNodes.filter { !it.readable }.forEachIndexed { idx, node ->
            inaccessibleItems.add(
                InaccessibleItem(
                    id = "INACC_SYSFS_${idx + 1}",
                    target = node.path,
                    collectorId = "find_hbm_fod_sysfs",
                    reason = node.error ?: "Lecture sysfs refusée",
                    impactOnDiagnostic = "Impossible de vérifier directement la valeur HBM/FOD sur ce nœud noyau.",
                )
            )
        }

        // 2. Gather core verified facts
        verifiedFacts.add(
            VerifiedFact(
                id = "FACT_ROOT",
                category = "environnement",
                statement = if (analysis.metadata.rootGranted) "Accès root vérifié (uid=0)" else "Accès root non accordé",
                exactPathOrKey = analysis.metadata.suBinaryPath ?: "su",
                observedValue = analysis.metadata.rootIdOutput,
                evidenceRef = "metadata.root_granted",
            )
        )
        verifiedFacts.add(
            VerifiedFact(
                id = "FACT_ROM_CLASS",
                category = "build",
                statement = if (analysis.metadata.isGsiDetected) "Image GSI / Treble détectée" else "ROM Stock / Custom ROM détectée",
                exactPathOrKey = "ro.system.build.fingerprint",
                observedValue = analysis.metadata.buildFingerprint,
                evidenceRef = "metadata.gsi_indicators",
            )
        )

        val hasBiometricHal = analysis.halVintfBinder.hidlInterfaces.any {
            it.interfaceName.contains("biometrics.fingerprint", true)
        } || analysis.halVintfBinder.aidlServices.any {
            it.serviceName.contains("biometrics.fingerprint", true)
        }
        val hasBioProcess = analysis.halVintfBinder.biometricAndDisplayProcesses.any {
            val p = it.processName.lowercase()
            !p.contains("fodanalyzer") &&
                (p.contains("fingerprint") || p.contains("biometrics") || p.contains("goodix") || p.contains("fpc") || p.contains("silead") || p.contains("egis"))
        }

        verifiedFacts.add(
            VerifiedFact(
                id = "FACT_HAL_REG",
                category = "hal",
                statement = if (hasBiometricHal) "Interface HAL biométrique enregistrée (HIDL/AIDL)" else "Aucune interface HAL fingerprint active détectée dans lshal/service list",
                exactPathOrKey = "lshal / service list",
                observedValue = "hidl=${analysis.halVintfBinder.hidlInterfaces.size}, aidl=${analysis.halVintfBinder.aidlServices.size}",
                evidenceRef = "hal_vintf_binder",
            )
        )

        // Check proprietary HBM/FOD property target paths (e.g. persist.sys.hbmservice_file ENOENT)
        val brokenPropTargets = analysis.proprietaryExtensionAudit?.propTargetPathChecks
            ?.filter { !it.exists }
            .orEmpty()
        if (brokenPropTargets.isNotEmpty()) {
            val firstBroken = brokenPropTargets.first()
            verifiedFacts.add(
                VerifiedFact(
                    id = "FACT_BROKEN_HBM_PROP_PATH",
                    category = "proprietary_extension",
                    statement = "Propriété HBM/FOD pointe vers un nœud sysfs inexistant (${firstBroken.configuredPath})",
                    exactPathOrKey = firstBroken.propertyKey,
                    observedValue = "${firstBroken.configuredPath} -> ${firstBroken.valueOrError}",
                    evidenceRef = "proprietary_extension_audit.prop_target_path_checks",
                )
            )
            anomalies.add(
                ComponentAnomaly(
                    id = "ANOM_BROKEN_HBM_PROP_TARGET",
                    component = firstBroken.propertyKey,
                    anomalyType = "MISSING_SYSFS_TARGET",
                    severity = "CRITICAL",
                    epistemicStatus = EpistemicStatus.VERIFIED_FACT,
                    details = "${firstBroken.propertyKey}=${firstBroken.configuredPath} est introuvable (ENOENT) alors que le noyau expose d'autres nœuds FOD/HBM.",
                    evidenceRefs = listOf("proprietary_extension_audit.prop_target_path_checks", "display_hbm_power_aod"),
                )
            )
        }

        val missingElfDeps = analysis.nativeBinariesElf.missingDependenciesSummary
        if (missingElfDeps.isNotEmpty()) {
            verifiedFacts.add(
                VerifiedFact(
                    id = "FACT_ELF_MISSING",
                    category = "elf_dependencies",
                    statement = "${missingElfDeps.size} dépendance(s) .so manquante(s) détectée(s) dans les binaires natifs",
                    exactPathOrKey = missingElfDeps.first().binaryPath,
                    observedValue = missingElfDeps.joinToString("; ") { "${it.binaryPath} -> ${it.missingLibrary}" },
                    evidenceRef = "native_binaries_elf.missing_dependencies_summary",
                )
            )
            anomalies.add(
                ComponentAnomaly(
                    id = "ANOM_ELF_DEP",
                    component = missingElfDeps.first().binaryPath,
                    anomalyType = "MISSING_SHARED_LIBRARY",
                    severity = "CRITICAL",
                    epistemicStatus = EpistemicStatus.VERIFIED_FACT,
                    details = "Bibliothèques DT_NEEDED introuvables : ${missingElfDeps.map { it.missingLibrary }.distinct().joinToString()}",
                    evidenceRefs = listOf("native_binaries_elf.missing_dependencies_summary"),
                )
            )
        }

        val crossPartitionWarnings = analysis.nativeBinariesElf.elfAudits.flatMap { audit ->
            audit.crossPartitionWarnings.map { w -> "${audit.path}: $w" }
        }
        if (crossPartitionWarnings.isNotEmpty()) {
            anomalies.add(
                ComponentAnomaly(
                    id = "ANOM_VNDK_CROSS",
                    component = "linker_namespace",
                    anomalyType = "VNDK_PARTITION_CROSS_LINK",
                    severity = "HIGH",
                    epistemicStatus = EpistemicStatus.VERIFIED_FACT,
                    details = crossPartitionWarnings.joinToString(" | "),
                    evidenceRefs = listOf("native_binaries_elf.elf_audits"),
                )
            )
        }

        val hasUdfpsCoords = analysis.udfpsAndSensor.udfpsSensorLocations.any { it.xPx != null && it.yPx != null } ||
            analysis.udfpsAndSensor.frameworkResUdfpsConfigs.isNotEmpty() ||
            analysis.udfpsAndSensor.systemUiUdfpsConfigs.isNotEmpty() ||
            analysis.udfpsAndSensor.sensorTypeInferred.startsWith("UDFPS_")

        val bestUdfpsLoc = analysis.udfpsAndSensor.udfpsSensorLocations.firstOrNull { it.xPx != null && it.yPx != null }
        verifiedFacts.add(
            VerifiedFact(
                id = "FACT_UDFPS_CONFIG",
                category = "udfps",
                statement = if (hasUdfpsCoords) "Configuration UDFPS présente (${analysis.udfpsAndSensor.sensorTypeInferred})" else "Aucune géométrie ou configuration UDFPS trouvée dans dumpsys/overlays",
                exactPathOrKey = "dumpsys fingerprint / props / overlays",
                observedValue = bestUdfpsLoc?.rawLine
                    ?: analysis.udfpsAndSensor.udfpsSensorLocations.firstOrNull()?.rawLine
                    ?: analysis.udfpsAndSensor.sensorTypeInferred,
                evidenceRef = "udfps_and_sensor",
            )
        )

        // SELinux AVC denials + CIL Synthesis
        val avcDenials = analysis.selinuxPermissions.avcDenialsMatched
        val cilRules = SelinuxCilSynthesizer.synthesize(analysis.selinuxPermissions)
        if (avcDenials.isNotEmpty()) {
            verifiedFacts.add(
                VerifiedFact(
                    id = "FACT_SELINUX_AVC",
                    category = "selinux",
                    statement = "${avcDenials.size} refus SELinux avc: denied liés à la biométrie/FOD/TEE détectés (${cilRules.size} règles CIL synthétisées)",
                    exactPathOrKey = "dmesg / logcat avc",
                    observedValue = avcDenials.first(),
                    evidenceRef = "selinux_permissions.avc_denials_matched",
                )
            )
            anomalies.add(
                ComponentAnomaly(
                    id = "ANOM_SELINUX_AVC",
                    component = "selinux",
                    anomalyType = "AVC_DENIED",
                    severity = "HIGH",
                    epistemicStatus = EpistemicStatus.VERIFIED_FACT,
                    details = "Refus SELinux détectés (${avcDenials.size}), incluant ${cilRules.count { it.isFodTeeDisplayCritical }} règle(s) critique(s) FOD/TEE/Display.",
                    evidenceRefs = listOf("selinux_permissions.avc_denials_matched", "avc_cil_synthesized_rules"),
                )
            )
        }

        // TEE / persist unlabeled anomaly detection
        val teeUnlabeledPersist = avcDenials.any {
            it.contains("unlabeled", true) && (it.contains("qseecomd", true) || it.contains("persist", true) || it.contains("tee", true))
        } || analysis.teeDetailedAudit?.persistAndVendorLabels?.any {
            it.selinuxLabel?.contains("unlabeled", true) == true
        } == true
        if (teeUnlabeledPersist) {
            anomalies.add(
                ComponentAnomaly(
                    id = "ANOM_TEE_PERSIST_UNLABELED",
                    component = "qseecomd / /mnt/vendor/persist",
                    anomalyType = "TEE_SELINUX_UNLABELED",
                    severity = "CRITICAL",
                    epistemicStatus = EpistemicStatus.VERIFIED_FACT,
                    details = "Le démon TEE (qseecomd) subit un refus SELinux sur /mnt/vendor/persist étiqueté 'unlabeled' sous GSI, bloquant l'accès aux données de calibration/clés biométriques.",
                    evidenceRefs = listOf("selinux_permissions.avc_denials_matched", "tee_detailed_audit"),
                )
            )
        }

        // 3. Dynamic trace evaluation (with strict false-positive filtering)
        val trace = analysis.dynamicEnrollmentTrace
        val liveCaptureErrorLine = trace.eventLogsMatched.firstOrNull { it.startsWith("live_capture_start_error:") }
        val liveCaptureUnavailable = trace.enrollmentAttempted &&
            trace.captureDurationMs == 0L &&
            trace.touchEventsCaptured.isEmpty() &&
            trace.logcatMatchedLines.isEmpty()
        val hasTouch = trace.touchEventsCaptured.isNotEmpty() ||
            trace.logcatMatchedLines.any { it.contains("fingerdown", true) || it.contains("onPointerDown", true) || it.contains("sendUdfpsPointerDown", true) }

        val hbmChanged = trace.hbmSysfsTimeline.any {
            it.changedFromBaseline &&
                !it.path.contains("/of_node/", ignoreCase = true) &&
                !it.path.endsWith("/fod_test") &&
                !StaticSystemCollector.isSysfsErrorOutput(it.value)
        }
        val hasRealEnrollProgress = DynamicEnrollmentTracer.hasRealEnrollProgress(
            logcatLines = trace.logcatMatchedLines,
            enrollCallbacks = trace.enrollCallbacks,
            preDumpsys = trace.preEnrollFingerprintDumpsys,
            postDumpsys = trace.postEnrollFingerprintDumpsys,
        )
        val halSelfManagedHbmAndProgress = hbmChanged && hasRealEnrollProgress
        val timeline = buildChronologicalTimeline(trace, halSelfManagedHbmAndProgress)

        val rawUiDisplayFailure = trace.logcatMatchedLines.any { l ->
            val ll = l.lowercase()
            (ll.contains("udfpsdisplaymode") && ll.contains("ondisabled is null")) ||
                (ll.contains("bufferqueueproducer") && ll.contains("disconnect: not connected")) ||
                ll.contains("error -19 (no_init)")
        }
        val hbmFatalUiFailure = !hbmChanged && rawUiDisplayFailure

        val hbmLogTriggered = trace.logcatMatchedLines.any { l ->
            val ll = l.lowercase()
            !ll.contains("ondisabled is null") &&
                !ll.contains("not connected") &&
                !ll.contains("mhbmdata=null") &&
                (ll.contains("hbm enabled") || ll.contains("hbm_mode") || ll.contains("lhbm") ||
                    ll.contains("dimlayer") || ll.contains("illumination") || ll.contains("fod_status") ||
                    ll.contains("fod_ui") || ll.contains("enablehbm"))
        } || trace.dmesgDeltaMatchedLines.any { it.contains("hbm", true) || it.contains("fod_ui", true) }

        val filteredErrorCallbacks = trace.errorCallbacks.filter {
            DynamicEnrollmentTracer.isFodRelevantBinderLine(it, trace.resolvedPids)
        }
        val filteredBinderErrors = trace.binderErrorBreakdown.filter {
            DynamicEnrollmentTracer.isFodRelevantBinderLine(it, trace.resolvedPids)
        }
        val rawHasUiCallbackNull = filteredErrorCallbacks.any {
            it.contains("callback null", true) || it.contains("ondisabled is null", true)
        } || filteredBinderErrors.any {
            it.contains("callback null", true) || it.contains("ondisabled is null", true)
        }
        val hasRecoverableEnrollQualityHint = trace.logcatMatchedLines.any {
            it.contains("GF_ERROR_DUPLICATE_AREA", true) ||
                it.contains("GF_ERROR_LOW_QUALITY", true) ||
                it.contains("GF_ERROR_PARTIAL", true) ||
                it.contains("GF_ERROR_TOO_SMALL", true)
        }
        val fatalHalTeeErrorLine = filteredErrorCallbacks.firstOrNull { line ->
            val ll = line.lowercase()
            val isUiDisconnect = ll.contains("surface failed to disconnect") ||
                ll.contains("bufferqueueproducer") ||
                ll.contains("callback null") ||
                ll.contains("ondisabled is null")
            val isRecoverableTeeEnrollRetry = ll.contains("[gf_hal][caentry]") &&
                (hasRealEnrollProgress || hasRecoverableEnrollQualityHint)
            !isUiDisconnect && !isRecoverableTeeEnrollRetry && (
                ll.contains("onerror") || ll.contains("deadobject") || ll.contains("tee") ||
                    ll.contains("qsee") || ll.contains("failed")
                )
        } ?: filteredBinderErrors.firstOrNull { line ->
            val ll = line.lowercase()
            ll.contains("deadobject") ||
                (ll.contains("binder") && (ll.contains("error") || ll.contains("failed") || ll.contains("denied")) &&
                    !ll.contains("callback null") && !ll.contains("oneway function results"))
        }
        val hasFatalHalTeeBinderError = fatalHalTeeErrorLine != null
        val hasCallbackNullError = rawHasUiCallbackNull && !halSelfManagedHbmAndProgress

        if (hasCallbackNullError) {
            anomalies.add(
                ComponentAnomaly(
                    id = "ANOM_UDFPS_CALLBACK_NULL",
                    component = "FingerprintCallback / UdfpsDisplayMode",
                    anomalyType = "NULL_BINDER_CALLBACK",
                    severity = "CRITICAL",
                    epistemicStatus = EpistemicStatus.VERIFIED_FACT,
                    details = "Des callbacks UDFPS critiques sont nuls durant l'enrôlement (sendUdfpsPointerDown callback null / UdfpsDisplayMode onDisabled is null), rompant la synchronisation entre Settings, SystemUI et le HAL.",
                    evidenceRefs = listOf("dynamic_enrollment_trace.error_callbacks", "dynamic_enrollment_trace.binder_error_breakdown"),
                )
            )
        }

        val hasChallenge = trace.challengeEvents.isNotEmpty() ||
            trace.logcatMatchedLines.any {
                it.contains("generateChallenge", true) ||
                    it.contains("preEnroll", true) ||
                    it.contains("FingerprintEnrollClient", true) ||
                    it.contains("fingerprint_enroll", true) ||
                    it.contains("[CaEntry]", true) ||
                    it.contains("invokeCommand", true)
            } || hasRealEnrollProgress

        val hasVendorAcquireHintOnly = !hasRealEnrollProgress && trace.enrollCallbacks.any {
            it.contains("onAcquired", true)
        }
        val hasEnrollSuccess = trace.logcatMatchedLines.any {
            it.contains("remaining=0", true) || (it.contains("EnrollResult", true) && it.contains("remaining: 0", true))
        }
        val hasBlockingError = hasFatalHalTeeBinderError || hasCallbackNullError || (!halSelfManagedHbmAndProgress && filteredErrorCallbacks.any {
            val ll = it.lowercase()
            ll.contains("error -19") || ll.contains("not connected")
        })

        // 4. Evaluate 7 Causal Stages strictly
        val stage1Ok = hasBiometricHal && hasBioProcess && missingElfDeps.isEmpty()
        val stage2Ok = analysis.udfpsAndSensor.hasFingerprintFeature && hasUdfpsCoords
        val stage3Ok = analysis.packagesOverlaysInit.biometricRelatedPackages.any { it.packageName.contains("systemui") } &&
            (analysis.udfpsAndSensor.systemUiUdfpsConfigs.isNotEmpty() ||
                analysis.udfpsAndSensor.systemUiServiceDumpExcerpt.isNotBlank() ||
                analysis.packagesOverlaysInit.overlayListMatched.isNotEmpty() ||
                hasUdfpsCoords)
        val stage4Ok = !trace.enrollmentAttempted || liveCaptureUnavailable || hasTouch
        val stage5Ok = !trace.enrollmentAttempted || liveCaptureUnavailable || hbmChanged || (hbmLogTriggered && !hbmFatalUiFailure)
        val stage6Ok = !trace.enrollmentAttempted || liveCaptureUnavailable || (hasChallenge && !hasBlockingError)
        val stage7Ok = !trace.enrollmentAttempted || (hasRealEnrollProgress && !hasCallbackNullError) ||
            (liveCaptureUnavailable && !hasBlockingError)

        val stages = listOf(
            CausalStageResult(
                stageIndex = 1,
                stageId = "STAGE_1_HAL_AND_VINTF",
                layer = "HAL / VINTF / ELF",
                status = if (stage1Ok) "PASS" else "FAIL",
                epistemicStatus = if (analysis.metadata.rootGranted) EpistemicStatus.VERIFIED_FACT else EpistemicStatus.INACCESSIBLE,
                observation = when {
                    !analysis.metadata.rootGranted -> "Audit HAL/ELF incomplet sans root."
                    missingElfDeps.isNotEmpty() -> "HAL présent mais ${missingElfDeps.size} bibliothèque(s) .so manquante(s)."
                    !hasBiometricHal -> "Aucune interface HAL fingerprint active dans lshal / service list."
                    !hasBioProcess -> "Aucun processus HAL biométrique actif détecté dans ps."
                    else -> "HAL biométrique actif et dépendances ELF principales résolues."
                },
                evidenceRefs = listOf("hal_vintf_binder", "native_binaries_elf"),
            ),
            CausalStageResult(
                stageIndex = 2,
                stageId = "STAGE_2_FRAMEWORK_UDFPS_CONFIG",
                layer = "Framework / BiometricService",
                status = if (stage2Ok) "PASS" else "FAIL",
                epistemicStatus = EpistemicStatus.VERIFIED_FACT,
                observation = if (stage2Ok) {
                    "Capteur détecté (${analysis.udfpsAndSensor.sensorTypeInferred}) avec coordonnées UDFPS."
                } else {
                    "Configuration UDFPS ou feature android.hardware.fingerprint absente/incomplète."
                },
                evidenceRefs = listOf("udfps_and_sensor"),
            ),
            CausalStageResult(
                stageIndex = 3,
                stageId = "STAGE_3_SYSTEMUI_OVERLAY",
                layer = "SystemUI / Overlays RRO",
                status = if (stage3Ok) "PASS" else "WARN",
                epistemicStatus = EpistemicStatus.VERIFIED_FACT,
                observation = if (stage3Ok) {
                    "SystemUI et overlays biométriques détectés (${analysis.packagesOverlaysInit.overlayListMatched.size} entrées)."
                } else {
                    "Aucun overlay RRO UDFPS/FOD explicite détecté pour SystemUI."
                },
                evidenceRefs = listOf("packages_overlays_init"),
            ),
            CausalStageResult(
                stageIndex = 4,
                stageId = "STAGE_4_TOUCH_AND_GEOMETRY",
                layer = "Input / Touch Kernel",
                status = when {
                    !trace.enrollmentAttempted -> "SKIPPED"
                    liveCaptureUnavailable -> "INACCESSIBLE"
                    stage4Ok -> "PASS"
                    else -> "FAIL"
                },
                epistemicStatus = if (trace.enrollmentAttempted && !liveCaptureUnavailable) EpistemicStatus.VERIFIED_FACT else EpistemicStatus.INACCESSIBLE,
                observation = when {
                    !trace.enrollmentAttempted -> "Enrôlement réel non exécuté."
                    liveCaptureUnavailable -> "Capture live indisponible (durée=0ms${liveCaptureErrorLine?.let { ", $it" }.orEmpty()})."
                    stage4Ok -> "${trace.touchEventsCaptured.size} événements tactiles capturés pendant l'enrôlement."
                    else -> "Aucun événement tactile/fingerdown capturé pendant l'enrôlement."
                },
                evidenceRefs = listOf("dynamic_enrollment_trace.touch_events_captured"),
            ),
            CausalStageResult(
                stageIndex = 5,
                stageId = "STAGE_5_ILLUMINATION_HBM_DISPLAY",
                layer = "Display HAL / SurfaceFlinger / HBM",
                status = when {
                    !trace.enrollmentAttempted -> "SKIPPED"
                    liveCaptureUnavailable -> "INACCESSIBLE"
                    stage5Ok -> "PASS"
                    else -> "FAIL"
                },
                epistemicStatus = when {
                    !trace.enrollmentAttempted || liveCaptureUnavailable -> EpistemicStatus.INACCESSIBLE
                    analysis.displayHbmPowerAod.hbmAndFodSysfsNodes.isEmpty() && !hbmLogTriggered && !hbmFatalUiFailure -> EpistemicStatus.HYPOTHESIS
                    else -> EpistemicStatus.VERIFIED_FACT
                },
                observation = when {
                    !trace.enrollmentAttempted -> "Enrôlement réel non exécuté."
                    liveCaptureUnavailable -> "Capture HBM live indisponible (durée=0ms)."
                    hbmChanged -> "Transition sysfs HBM/luminosité observée (${trace.hbmSysfsTimeline.count { it.changedFromBaseline }} échantillons modifiés)."
                    hbmFatalUiFailure -> "Échec d'illumination HBM/Overlay vérifié : UdfpsDisplayMode onDisabled is null / Surface disconnect -19 et sysfs HBM inchangé."
                    hbmLogTriggered -> "Activité HBM/dimlayer observée dans les logs Display/SystemUI."
                    else -> "Aucune activation HBM ni transition sur les nœuds FOD sysfs pendant l'appui tactile."
                },
                evidenceRefs = listOf("display_hbm_power_aod", "dynamic_enrollment_trace.hbm_sysfs_timeline", "dynamic_enrollment_trace.logcat_matched_lines"),
            ),
            CausalStageResult(
                stageIndex = 6,
                stageId = "STAGE_6_TEE_CHALLENGE_AND_HAL_ENROLL",
                layer = "TEE / FingerprintService / Binder",
                status = when {
                    !trace.enrollmentAttempted -> "SKIPPED"
                    liveCaptureUnavailable -> "INACCESSIBLE"
                    stage6Ok -> "PASS"
                    else -> "FAIL"
                },
                epistemicStatus = if (trace.enrollmentAttempted && !liveCaptureUnavailable) EpistemicStatus.VERIFIED_FACT else EpistemicStatus.INACCESSIBLE,
                observation = when {
                    !trace.enrollmentAttempted -> "Enrôlement réel non exécuté."
                    liveCaptureUnavailable -> "Trace logcat/Binder live indisponible (durée=0ms)."
                    hasBlockingError -> "Rupture Binder/Callback/TEE durant l'enrôlement : ${fatalHalTeeErrorLine ?: filteredBinderErrors.firstOrNull() ?: filteredErrorCallbacks.firstOrNull()}"
                    hasChallenge -> "Initialisation TEE / HAL enroll observée (${trace.challengeEvents.size} événements) sans erreur Binder bloquante."
                    else -> "Aucun challenge TEE ni callback HAL enroll observé dans la trace."
                },
                evidenceRefs = listOf("dynamic_enrollment_trace.challenge_events", "dynamic_enrollment_trace.error_callbacks", "dynamic_enrollment_trace.binder_error_breakdown"),
            ),
            CausalStageResult(
                stageIndex = 7,
                stageId = "STAGE_7_SENSOR_ACQUIRE_AND_CALLBACK",
                layer = "Capteur FOD & Callbacks",
                status = when {
                    !trace.enrollmentAttempted -> "SKIPPED"
                    hasRealEnrollProgress && !hasCallbackNullError -> "PASS"
                    liveCaptureUnavailable -> "INACCESSIBLE"
                    stage7Ok -> "PASS"
                    else -> "FAIL"
                },
                epistemicStatus = if (trace.enrollmentAttempted && (!liveCaptureUnavailable || hasRealEnrollProgress)) EpistemicStatus.VERIFIED_FACT else EpistemicStatus.INACCESSIBLE,
                observation = when {
                    !trace.enrollmentAttempted -> "Enrôlement réel non exécuté."
                    hasEnrollSuccess -> "Enrôlement complété (remaining=0) avec callbacks HAL valides."
                    hasRealEnrollProgress -> "Progression d'enrôlement vérifiée (onEnrollResult / incrément dumpsys)."
                    liveCaptureUnavailable -> "Capture live indisponible et aucun incrément d'empreinte détecté dans dumpsys."
                    hasVendorAcquireHintOnly -> "Seuls des indices onAcquired vendor ont été émis sans aucun onEnrollResult ni incrément d'empreinte."
                    else -> "Aucun callback d'enrôlement capteur reçu pendant la tentative."
                },
                evidenceRefs = listOf("dynamic_enrollment_trace.enroll_callbacks", "dynamic_enrollment_trace.enrollment_progress_steps"),
            ),
        )

        // 5. Identify First Breakpoint
        val firstFailedStage = stages.firstOrNull { it.status == "FAIL" }
        val firstBreakpoint = if (firstFailedStage != null) {
            val firstErrorTime = timeline.firstOrNull { it.severity == "ERROR" }?.relativeMs
            FirstBreakpointAnalysis(
                breakpointDetected = true,
                stageId = firstFailedStage.stageId,
                layer = firstFailedStage.layer,
                expectedTransition = expectedTransitionFor(firstFailedStage.stageId),
                observedState = firstFailedStage.observation,
                deltaMsFromEnrollStart = firstErrorTime,
                epistemicStatus = firstFailedStage.epistemicStatus,
                rootCauseSummary = firstFailedStage.observation,
                evidenceRefs = firstFailedStage.evidenceRefs,
            )
        } else {
            FirstBreakpointAnalysis(
                breakpointDetected = false,
                stageId = "NONE",
                layer = "COMPLETE_CHAIN",
                expectedTransition = "Toutes les étapes FOD validées",
                observedState = if (trace.enrollmentAttempted) {
                    "Chaîne FOD complète observée pendant l'enrôlement."
                } else {
                    "Audit statique validé ; capture dynamique ignorée."
                },
                deltaMsFromEnrollStart = null,
                epistemicStatus = EpistemicStatus.VERIFIED_FACT,
                rootCauseSummary = "Aucun point de rupture bloquant détecté.",
                evidenceRefs = listOf("causal_pipeline_stages"),
            )
        }

        // 6. Finger-Down Causal Trace & Cross-ROM Diff
        val fingerDownTrace = buildFingerDownCausalTrace(
            trace = trace,
            hbmChanged = hbmChanged,
            hasCallbackNullError = hasCallbackNullError,
            hasRealEnrollProgress = hasRealEnrollProgress,
            liveCaptureUnavailable = liveCaptureUnavailable,
            liveCaptureErrorLine = liveCaptureErrorLine,
        )
        val crossRomDiff = referenceAnalysis?.let { CrossRomDiffEngine.compare(it, analysis) }
        val vendorVsGsiGaps = buildVendorVsGsiContractGaps(
            analysis = analysis,
            hbmChanged = hbmChanged,
            hbmFatalUiFailure = hbmFatalUiFailure,
            hasCallbackNullError = hasCallbackNullError,
            teeUnlabeledPersist = teeUnlabeledPersist,
            hasRealEnrollProgress = hasRealEnrollProgress,
            hasVendorAcquireHintOnly = hasVendorAcquireHintOnly,
            liveCaptureUnavailable = liveCaptureUnavailable,
        )

        // 7. Ranked Hypotheses & Minimal GSI Patch Recommendations (zero vendor/boot edits)
        buildHypothesesAndGsiPatches(
            analysis = analysis,
            firstBreakpoint = firstBreakpoint,
            hasBiometricHal = hasBiometricHal,
            hasUdfpsCoords = hasUdfpsCoords,
            hbmChanged = hbmChanged,
            hbmLogTriggered = hbmLogTriggered && !hbmFatalUiFailure,
            hasCallbackNullError = hasCallbackNullError,
            teeUnlabeledPersist = teeUnlabeledPersist,
            liveCaptureUnavailable = liveCaptureUnavailable,
            cilRules = cilRules,
            crossRomDiff = crossRomDiff,
            vendorVsGsiGaps = vendorVsGsiGaps,
            hypotheses = hypotheses,
            patches = patches,
        )

        val verifiedCount = analysis.collectorExecutionLog.count { it.status == "VERIFIED" }
        val totalCollectors = analysis.collectorExecutionLog.size.coerceAtLeast(1)
        val completeness = ((verifiedCount * 100) / totalCollectors).coerceIn(0, 100)

        val overallStatus = when {
            !analysis.metadata.rootGranted -> "PARTIAL_NO_ROOT"
            firstBreakpoint.breakpointDetected -> "BREAKPOINT_${firstBreakpoint.stageId}"
            !trace.enrollmentAttempted -> "STATIC_ONLY_OK"
            liveCaptureUnavailable && hasRealEnrollProgress -> "ENROLLED_WITHOUT_LIVE_TRACE"
            liveCaptureUnavailable -> "PARTIAL_LIVE_CAPTURE_UNAVAILABLE"
            hasBlockingError -> "ENROLL_WITH_ERRORS"
            else -> "FOD_CHAIN_OPERATIONAL"
        }

        val outcome = when {
            !trace.enrollmentAttempted -> "NOT_ATTEMPTED"
            hasEnrollSuccess -> "SUCCESS"
            hasRealEnrollProgress && !hasBlockingError -> "PARTIAL_ENROLLED"
            liveCaptureUnavailable -> "LIVE_CAPTURE_UNAVAILABLE"
            hasBlockingError -> "FAILED_WITH_CALLBACK_ERROR"
            hasVendorAcquireHintOnly -> "FAILED_ACQUIRED_ONLY_NO_PROGRESS"
            else -> "NO_SENSOR_RESPONSE"
        }

        val summaryFr = when {
            firstBreakpoint.breakpointDetected ->
                "Point de rupture identifié à l'étage ${firstBreakpoint.stageId} (${firstBreakpoint.layer}) : ${firstBreakpoint.rootCauseSummary}"
            liveCaptureUnavailable && hasRealEnrollProgress ->
                "Enrôlement confirmé dans dumpsys malgré l'échec de démarrage du tracer live (${liveCaptureErrorLine ?: "durée=0ms"})."
            liveCaptureUnavailable ->
                "Audit statique complet ; la capture dynamique live n'a pas démarré (${liveCaptureErrorLine ?: "durée=0ms"})."
            else ->
                "Chaîne FOD vérifiée sans point de rupture bloquant (${verifiedFacts.size} faits vérifiés, ${vendorVsGsiGaps.size} écart(s) Vendor/GSI)."
        }

        val signature = ComparisonSignature(
            romClassification = if (analysis.metadata.isGsiDetected) "GSI" else "STOCK",
            androidSdk = analysis.metadata.androidSdk,
            vndkVersion = analysis.metadata.vndkVersion,
            halInterfaces = analysis.halVintfBinder.hidlInterfaces.map { it.interfaceName }.distinct().sorted(),
            aidlServices = analysis.halVintfBinder.aidlServices.map { it.serviceName }.distinct().sorted(),
            sensorTypeInferred = analysis.udfpsAndSensor.sensorTypeInferred,
            udfpsCoordinates = analysis.udfpsAndSensor.udfpsSensorLocations.mapNotNull { loc ->
                if (loc.xPx != null && loc.yPx != null && loc.radiusPx != null) {
                    "${loc.xPx},${loc.yPx},${loc.radiusPx}"
                } else null
            }.distinct(),
            missingElfLibraries = missingElfDeps.map { it.missingLibrary }.distinct().sorted(),
            hbmSysfsPaths = analysis.displayHbmPowerAod.hbmAndFodSysfsNodes.map { it.path }.distinct().sorted(),
            activeOverlays = analysis.packagesOverlaysInit.overlayListMatched.filter { it.startsWith("[x]") }.sorted(),
            avcDenialsCount = avcDenials.size,
            keyProperties = analysis.systemProperties.fodUdfpsProps + analysis.systemProperties.fingerprintProps,
            stagesPassed = stages.filter { it.status == "PASS" }.map { it.stageId },
            firstBreakpointStage = firstBreakpoint.stageId,
        )

        return FodDiagnosticReport(
            metadata = DiagnosticMetadata(
                generatedAtIso = SuCommandRunner.isoNow(),
                systemAnalysisSchemaVersion = analysis.schemaVersion,
                deviceModel = "${analysis.metadata.deviceManufacturer} ${analysis.metadata.deviceModel}",
                androidRelease = analysis.metadata.androidRelease,
                androidSdk = analysis.metadata.androidSdk,
                romClassification = if (analysis.metadata.isGsiDetected) "GSI / Treble" else "Stock / Constructeur",
                rootAvailable = analysis.metadata.rootGranted,
            ),
            executiveSummary = ExecutiveSummary(
                overallStatus = overallStatus,
                completenessScorePercent = completeness,
                enrollmentAttempted = trace.enrollmentAttempted,
                enrollmentOutcome = outcome,
                summaryFr = summaryFr,
            ),
            causalPipelineStages = stages,
            firstBreakpoint = firstBreakpoint,
            chronologicalTimeline = timeline,
            fingerDownCausalTrace = fingerDownTrace,
            avcCilSynthesizedRules = cilRules,
            vendorVsGsiContractGaps = vendorVsGsiGaps,
            crossRomDiff = crossRomDiff,
            verifiedFacts = verifiedFacts,
            inaccessibleInformation = inaccessibleItems,
            anomaliesAndDependencies = anomalies,
            hypothesesRanked = hypotheses.sortedByDescending { it.confidenceScore }.mapIndexed { idx, h -> h.copy(rank = idx + 1) },
            gsiMinimalPatchRecommendations = patches,
            comparisonSignature = signature,
        )
    }

    private fun buildFingerDownCausalTrace(
        trace: DynamicEnrollmentTrace,
        hbmChanged: Boolean,
        hasCallbackNullError: Boolean,
        hasRealEnrollProgress: Boolean,
        liveCaptureUnavailable: Boolean,
        liveCaptureErrorLine: String?,
    ): FingerDownCausalTrace {
        val touchEvents = trace.touchEventsCaptured
        val downEv = touchEvents.firstOrNull {
            it.code.contains("BTN_TOUCH") && (it.value.equals("DOWN", true) || it.value == "1")
        } ?: touchEvents.firstOrNull()
        val downTimeSec = downEv?.timestampSec?.toDoubleOrNull()

        val upEv = if (downEv != null) {
            val downIdx = touchEvents.indexOf(downEv)
            touchEvents.drop(downIdx + 1).firstOrNull {
                it.code.contains("BTN_TOUCH") && (it.value.equals("UP", true) || it.value == "0")
            }
        } else null
        val upTimeSec = upEv?.timestampSec?.toDoubleOrNull()

        val durationMs = if (downTimeSec != null && upTimeSec != null && upTimeSec >= downTimeSec) {
            ((upTimeSec - downTimeSec) * 1000.0).roundToLong()
        } else null

        val correlated = mutableListOf<CorrelatedTouchEvent>()

        if (downEv != null) {
            correlated.add(
                CorrelatedTouchEvent(
                    relativeToTouchMs = 0L,
                    layer = "Input Kernel",
                    source = "getevent",
                    processName = "touch_driver",
                    summary = "${downEv.device} ${downEv.code}=${downEv.value} (début fenêtre tactile)",
                )
            )
        }
        if (upEv != null) {
            correlated.add(
                CorrelatedTouchEvent(
                    relativeToTouchMs = durationMs,
                    layer = "Input Kernel",
                    source = "getevent",
                    processName = "touch_driver",
                    summary = "${upEv.device} ${upEv.code}=${upEv.value} (fin fenêtre tactile)",
                )
            )
        }

        trace.hbmSysfsTimeline.filter { it.changedFromBaseline }.take(15).forEach { sample ->
            correlated.add(
                CorrelatedTouchEvent(
                    relativeToTouchMs = sample.offsetMs,
                    layer = "Display / HBM Sysfs",
                    source = "sysfs_poller",
                    processName = "kernel",
                    summary = "${sample.path} -> ${sample.value}",
                )
            )
        }

        val pidRegex = Regex("""^\d+\.\d+\s+(\d+)\s+\d+\s+[VDIWEFA]\s+""")
        val filteredBinder = trace.binderErrorBreakdown.filter {
            DynamicEnrollmentTracer.isFodRelevantBinderLine(it, trace.resolvedPids)
        }
        val keyLogLines = (filteredBinder + trace.enrollCallbacks + trace.errorCallbacks + trace.challengeEvents)
            .distinct()
            .filter { l ->
                val ll = l.lowercase()
                ll.contains("pointerdown") || ll.contains("pointerup") ||
                    ll.contains("udfpsdisplaymode") || ll.contains("bufferqueueproducer") ||
                    ll.contains("onacquired") || ll.contains("onenroll") ||
                    ll.contains("gf_hal") || ll.contains("hbm") ||
                    ll.contains("generatechallenge") || ll.contains("onerror") ||
                    ll.contains("avc:")
            }
            .take(50)

        for (line in keyLogLines) {
            val pid = pidRegex.find(line)?.groupValues?.get(1)
            val procName = pid?.let { trace.resolvedPids[it] }
            val ll = line.lowercase()
            val layer = when {
                ll.contains("udfpsdisplaymode") || ll.contains("bufferqueue") || ll.contains("hbm") -> "SystemUI / SurfaceFlinger"
                ll.contains("fingerprintcallback") || ll.contains("pointerdown") || ll.contains("pointerup") -> "Framework / Settings Callback"
                ll.contains("gf_hal") || ll.contains("onacquired") || ll.contains("onenroll") -> "Fingerprint HAL / Callbacks"
                ll.contains("avc:") -> "SELinux"
                else -> "BiometricService"
            }
            correlated.add(
                CorrelatedTouchEvent(
                    relativeToTouchMs = null,
                    layer = layer,
                    source = "logcat",
                    processName = procName ?: pid?.let { "pid=$it" },
                    summary = line.take(260),
                )
            )
        }

        val verdict = when {
            !trace.enrollmentAttempted -> "Enrôlement réel non exécuté."
            liveCaptureUnavailable -> "Capture live non démarrée (durée=0ms${liveCaptureErrorLine?.let { " — $it" }.orEmpty()})."
            downEv == null -> "Aucun appui BTN_TOUCH détecté dans getevent pendant la capture."
            !hbmChanged && hasCallbackNullError -> "Rupture critique durant l'appui (${durationMs ?: 0}ms) : callback UDFPS nul (sendUdfpsPointerDown / onDisabled is null) et aucune transition HBM sysfs."
            !hbmChanged && !hasRealEnrollProgress -> "Appui tactile capturé (${durationMs ?: 0}ms), mais aucune illumination HBM sysfs ni progression onEnrollResult."
            hasRealEnrollProgress && hbmChanged -> "Chaîne Finger-Down -> HBM -> progression capteur observée avec succès."
            else -> "Fenêtre tactile capturée (${durationMs ?: 0}ms) ; vérifier la séquence corrélée ci-dessus."
        }

        return FingerDownCausalTrace(
            touchWindowDetected = downEv != null,
            firstDownTimestampSec = downEv?.timestampSec,
            firstUpTimestampSec = upEv?.timestampSec,
            touchDurationMs = durationMs,
            correlatedEvents = correlated,
            hbmSysfsTransitionDetected = hbmChanged,
            callbackNullErrorsDetected = hasCallbackNullError,
            halEnrollProgressDetected = hasRealEnrollProgress,
            verdict = verdict,
        )
    }

    private fun buildVendorVsGsiContractGaps(
        analysis: FodSystemAnalysis,
        hbmChanged: Boolean,
        hbmFatalUiFailure: Boolean,
        hasCallbackNullError: Boolean,
        teeUnlabeledPersist: Boolean,
        hasRealEnrollProgress: Boolean,
        hasVendorAcquireHintOnly: Boolean,
        liveCaptureUnavailable: Boolean,
    ): List<VendorVsGsiContractGap> {
        val gaps = mutableListOf<VendorVsGsiContractGap>()
        val trace = analysis.dynamicEnrollmentTrace
        val vendorSysfsRefs = DynamicEnrollmentTracer.prioritizeSysfsTargets(
            analysis.nativeBinariesElf.vendorFodBinaryStrings
                .flatMap { it.sysfsAndDevPaths }
                .filter {
                    val l = it.lowercase()
                    l.contains("hbm") || l.contains("fod") || l.contains("disp_param") || l.contains("dimlayer") || l.contains("brightness")
                }
        )
        val liveKernelNodeMap = (analysis.displayHbmPowerAod.hbmAndFodSysfsNodes + analysis.displayHbmPowerAod.drmDisplayNodes)
            .filter {
                it.readable &&
                    !it.path.contains("/of_node/", ignoreCase = true) &&
                    !it.path.endsWith("/fod_test") &&
                    (it.path.contains("hbm", true) || it.path.contains("fod", true) || it.path.endsWith("disp_param") || it.path.endsWith("/brightness"))
            }
            .associateBy { it.path }
        val liveKernelHbmNodes = DynamicEnrollmentTracer.prioritizeSysfsTargets(liveKernelNodeMap.keys.toList())
            .mapNotNull { p -> liveKernelNodeMap[p]?.let { "${it.path}(val=${it.value},label=${it.selinuxLabel})" } }

        val brokenTargets = analysis.proprietaryExtensionAudit?.propTargetPathChecks?.filter { !it.exists }.orEmpty()
        val hasNullHbmData = analysis.displayHbmPowerAod.dumpsysDisplayExcerpt.contains("mHbmData=null", ignoreCase = true)
        val udfpsCustomFalse = analysis.systemProperties.fodUdfpsProps.entries.any {
            it.key.contains("udfps", true) && it.value.equals("false", ignoreCase = true)
        }

        // 1. HBM / Display HAL bridge contract gap (never trigger solely on mHbmData=null)
        if (brokenTargets.isNotEmpty() || hbmFatalUiFailure || (trace.enrollmentAttempted && !liveCaptureUnavailable && !hbmChanged)) {
            val expectedNodes = (vendorSysfsRefs + liveKernelHbmNodes).distinct().take(6)
            val observedParts = buildList {
                if (brokenTargets.isNotEmpty()) {
                    add(brokenTargets.joinToString("; ") { "${it.propertyKey}=${it.configuredPath} -> ENOENT" })
                }
                if (hasNullHbmData) add("DisplayDeviceConfig: mHbmData=null")
                if (udfpsCustomFalse) add("persist.sys.udfps.custom=false")
                if (hbmFatalUiFailure) add("UdfpsDisplayMode/SurfaceView: échec activation HBM (onDisabled is null / disconnect -19)")
                if (trace.enrollmentAttempted && !liveCaptureUnavailable && !hbmChanged) add("hbm_sysfs_timeline: 0 transition pendant l'appui")
            }
            gaps.add(
                VendorVsGsiContractGap(
                    id = "GAP_HBM_DISPLAY_BRIDGE",
                    domain = "HBM_DISPLAY_BRIDGE",
                    severity = "CRITICAL",
                    vendorExpectation = if (expectedNodes.isNotEmpty()) {
                        "Le binaire/noyau vendor attend le contrôle HBM via : ${expectedNodes.joinToString(", ")}"
                    } else {
                        "Le capteur optique vendor exige un basculement HBM maximal + couche dimlayer pendant l'appui FOD."
                    },
                    gsiObservedState = observedParts.joinToString(" | ").ifBlank { "Aucun nœud HBM activé côté GSI." },
                    blockingEffect = "Le panneau AMOLED ne passe pas en mode HBM sous le doigt : le capteur optique ne reçoit pas assez de lumière pour valider les crêtes.",
                    evidenceRefs = listOf(
                        "proprietary_extension_audit.prop_target_path_checks",
                        "native_binaries_elf.vendor_fod_binary_strings",
                        "display_hbm_power_aod.dumpsys_display_excerpt",
                        "dynamic_enrollment_trace.hbm_sysfs_timeline",
                    ),
                    gsiActionableFix = "Configurer persist.sys.hbmservice_file (ou le pont UdfpsDisplayMode côté system_ext) vers le nœud noyau réel (${liveKernelHbmNodes.firstOrNull()?.substringBefore('(') ?: vendorSysfsRefs.firstOrNull() ?: "hbm/disp_param"}) et fournir les seuils HBM dans DisplayDeviceConfig.",
                )
            )
        }

        // 2. UDFPS Callback / SystemUI Overlay contract gap (only on real runtime failures or missing coordinates)
        val bqDisconnect = trace.logcatMatchedLines.any {
            it.contains("BufferQueueProducer", true) && (it.contains("not connected", true) || it.contains("error -19", true))
        }
        val bqDisconnectBlocking = bqDisconnect && !(hbmChanged && hasRealEnrollProgress)
        val missingCoords = analysis.udfpsAndSensor.udfpsSensorLocations.none { it.xPx != null && it.yPx != null }
        if (hasCallbackNullError || bqDisconnectBlocking || missingCoords) {
            val observedParts = buildList {
                if (hasCallbackNullError) add("FingerprintCallback: sendUdfpsPointerDown/Up callback null | UdfpsDisplayMode: onDisabled is null")
                if (bqDisconnectBlocking) add("BufferQueueProducer[UdfpsControllerOverlay]: disconnect: not connected / Error -19 (NO_INIT)")
                if (missingCoords) add("Coordonnées UDFPS (X,Y,R) non résolues dans dumpsys/overlays")
                val fwKeys = analysis.udfpsAndSensor.frameworkResUdfpsConfigs.keys.joinToString(",")
                if (fwKeys.isNotBlank()) add("framework_res détecté=[$fwKeys]")
            }
            val coords = (analysis.udfpsAndSensor.udfpsSensorLocations.firstOrNull { it.xPx != null && it.yPx != null }
                ?: analysis.udfpsAndSensor.udfpsSensorLocations.firstOrNull())?.let {
                "${it.xPx ?: "?"},${it.yPx ?: "?"},${it.radiusPx ?: "?"}"
            } ?: "non résolues"
            gaps.add(
                VendorVsGsiContractGap(
                    id = "GAP_UDFPS_CALLBACK_OVERLAY",
                    domain = "UDFPS_CALLBACK_OVERLAY",
                    severity = "CRITICAL",
                    vendorExpectation = "SystemUI/Settings GSI doit enregistrer IUdfpsOverlayController + UdfpsDisplayMode pour la géométrie ($coords) et maintenir la SurfaceView d'illumination connectée.",
                    gsiObservedState = observedParts.joinToString(" | "),
                    blockingEffect = "Rupture de contrat Binder/UI : l'événement fingerDown est reçu par le HAL mais aucun callback UDFPS actif ni surface d'illumination n'est attaché.",
                    evidenceRefs = listOf(
                        "dynamic_enrollment_trace.binder_error_breakdown",
                        "dynamic_enrollment_trace.error_callbacks",
                        "udfps_and_sensor.udfps_sensor_locations",
                    ),
                    gsiActionableFix = "Ajouter un RRO SystemUI/Framework dans /product ou /system_ext déclarant config_udfps_sensor_location/props, config_udfps_hbm_type, config_udfps_illumination_transition_ms, et aligner le pont UdfpsController GSI.",
                )
            )
        }

        // 3. Proprietary Extension / HWService / VINTF / Compat HAL gap
        val hasAidlFp = analysis.halVintfBinder.aidlServices.any {
            it.serviceName.contains("biometrics.fingerprint.IFingerprint", ignoreCase = true)
        }
        val hwSvcDenials = analysis.selinuxPermissions.avcDenialsMatched.filter {
            it.contains("hwservice_manager", true) || it.contains("default_android_hwservice", true) || it.contains("IFingerprint", true)
        }
        val activeHwSvcDenials = if (hasAidlFp) {
            hwSvcDenials.filterNot { it.contains("com.fingerprints.extension", ignoreCase = true) }
        } else hwSvcDenials

        val unregisteredVintfHals = analysis.halVintfBinder.hidlInterfaces.filter {
            it.status.contains("not_registered_vintf", true) || it.status == "N"
        }
        val significantUnregisteredVintf = if (hasAidlFp) emptyList() else unregisteredVintfHals

        val conflictingCompatProps = analysis.systemProperties.fingerprintProps.entries
            .filter { (k, _) ->
                val kl = k.lowercase()
                kl.contains("fps_hal") && (kl.contains("oplus") || kl.contains("oppo") || kl.contains("compat"))
            }
            .map { "${it.key}=${it.value}" }
        val extIfaces = analysis.proprietaryExtensionAudit?.vendorExtensionInterfaces.orEmpty()

        if (activeHwSvcDenials.isNotEmpty() || significantUnregisteredVintf.isNotEmpty() || conflictingCompatProps.isNotEmpty() ||
            analysis.nativeBinariesElf.missingDependenciesSummary.isNotEmpty()
        ) {
            val expected = buildList {
                if (significantUnregisteredVintf.isNotEmpty()) {
                    add("Manifest vendor déclare : ${significantUnregisteredVintf.joinToString { it.interfaceName }}")
                }
                if (extIfaces.isNotEmpty()) {
                    add("Extensions HAL détectées : ${extIfaces.take(4).joinToString()}")
                }
            }.joinToString(" ; ").ifBlank { "Enregistrement HIDL/AIDL complet + accès aux hwservices d'extension optique vendor." }

            val observed = buildList {
                if (activeHwSvcDenials.isNotEmpty()) add("SELinux hwservice_manager denied (${activeHwSvcDenials.size}x) : ${activeHwSvcDenials.first().take(180)}")
                if (significantUnregisteredVintf.isNotEmpty()) add("lshal indique not_registered_vintf (N) dans le manifest/matrix GSI")
                if (conflictingCompatProps.isNotEmpty()) add("Services compat OEM GSI parasites : ${conflictingCompatProps.joinToString()}")
                if (analysis.nativeBinariesElf.missingDependenciesSummary.isNotEmpty()) {
                    add("DT_NEEDED manquantes : ${analysis.nativeBinariesElf.missingDependenciesSummary.joinToString { it.missingLibrary }}")
                }
            }.joinToString(" | ")

            gaps.add(
                VendorVsGsiContractGap(
                    id = "GAP_HAL_VINTF_EXTENSION",
                    domain = "HAL_VINTF_EXTENSION",
                    severity = if (activeHwSvcDenials.isNotEmpty() || analysis.nativeBinariesElf.missingDependenciesSummary.isNotEmpty()) "CRITICAL" else "HIGH",
                    vendorExpectation = expected,
                    gsiObservedState = observed,
                    blockingEffect = "Les extensions propriétaires biométriques (ex. IFingerprintOptical / IGoodixFingerprintDaemon) ne sont pas reconnues ou sont bloquées par hwservice_contexts/VINTF côté GSI.",
                    evidenceRefs = listOf(
                        "hal_vintf_binder.hidl_interfaces",
                        "selinux_permissions.avc_denials_matched",
                        "proprietary_extension_audit.vendor_extension_interfaces",
                    ),
                    gsiActionableFix = "Déclarer les interfaces vendor dans /system_ext/etc/vintf/compatibility_matrix.xml, mapper l'extension dans hwservice_contexts + system_ext_sepolicy.cil, et désactiver les services compat d'autres constructeurs.",
                )
            )
        }

        // 4. TEE / Persist / Firmware SELinux denials
        val sfFirmwareDenial = analysis.selinuxPermissions.avcDenialsMatched.any {
            it.contains("surfaceflinger", true) && (it.contains("vendor_firmware_file", true) || it.contains("firmware", true))
        }
        val teeAvcs = analysis.selinuxPermissions.avcDenialsMatched.filter {
            it.contains("qseecom", true) || it.contains("u:r:tee:", true) || it.contains("unlabeled", true) || it.contains("vendor_firmware_file", true)
        }
        if (teeUnlabeledPersist || sfFirmwareDenial || teeAvcs.isNotEmpty()) {
            gaps.add(
                VendorVsGsiContractGap(
                    id = "GAP_TEE_PERSIST_SELINUX",
                    domain = "TEE_PERSIST_SELINUX",
                    severity = if (teeUnlabeledPersist) "CRITICAL" else "HIGH",
                    vendorExpectation = "qseecomd (u:r:tee:s0) doit accéder à /mnt/vendor/persist étiqueté correctement, et SurfaceFlinger doit lire les firmwares/calibration affichage sans refus avc.",
                    gsiObservedState = teeAvcs.take(3).joinToString(" | ").ifBlank { "/mnt/vendor/persist étiqueté unlabeled sous GSI." },
                    blockingEffect = "Le TEE TrustZone et la pile graphique subissent des refus SELinux au montage/accès calibration FOD.",
                    evidenceRefs = listOf(
                        "selinux_permissions.avc_denials_matched",
                        "tee_detailed_audit.persist_and_vendor_labels",
                        "avc_cil_synthesized_rules",
                    ),
                    gsiActionableFix = "Appliquer les règles CIL générées dans avc_cil_synthesized_rules au fichier /system_ext/etc/selinux/system_ext_sepolicy.cil et corriger le file_context de /mnt/vendor/persist côté GSI.",
                )
            )
        }

        // 5. Enrollment completion gap (onAcquired without onEnrollResult)
        if (trace.enrollmentAttempted && !liveCaptureUnavailable && !hasRealEnrollProgress) {
            val preStats = DynamicEnrollmentTracer.extractPrintsStats(trace.preEnrollFingerprintDumpsys) ?: "inconnu"
            val postStats = DynamicEnrollmentTracer.extractPrintsStats(trace.postEnrollFingerprintDumpsys) ?: "inconnu"
            gaps.add(
                VendorVsGsiContractGap(
                    id = "GAP_ENROLL_COMPLETION",
                    domain = "ENROLL_COMPLETION",
                    severity = "CRITICAL",
                    vendorExpectation = "Après appui tactile et illumination HBM, le HAL doit retourner onEnrollResult(remaining=N..0) et incrémenter le compteur d'empreintes.",
                    gsiObservedState = if (hasVendorAcquireHintOnly) {
                        "Indices vendor onAcquired uniquement (${trace.enrollCallbacks.count { it.contains("onAcquired", true) }}x), 0 onEnrollResult, dumpsys prints: ($preStats) -> ($postStats)."
                    } else {
                        "0 onEnrollResult et 0 progression dans dumpsys ($preStats -> $postStats)."
                    },
                    blockingEffect = "Le HAL capteur détecte le doigt physiquement mais rejette l'acquisition optique sans produire de modèle biométrique.",
                    evidenceRefs = listOf(
                        "dynamic_enrollment_trace.enroll_callbacks",
                        "dynamic_enrollment_trace.enrollment_progress_steps",
                    ),
                    gsiActionableFix = "Corriger en priorité GAP_HBM_DISPLAY_BRIDGE, GAP_UDFPS_CALLBACK_OVERLAY et GAP_TEE_PERSIST_SELINUX pour que le capteur lise une image nette.",
                )
            )
        }

        return gaps
    }

    private fun buildHypothesesAndGsiPatches(
        analysis: FodSystemAnalysis,
        firstBreakpoint: FirstBreakpointAnalysis,
        hasBiometricHal: Boolean,
        hasUdfpsCoords: Boolean,
        hbmChanged: Boolean,
        hbmLogTriggered: Boolean,
        hasCallbackNullError: Boolean,
        teeUnlabeledPersist: Boolean,
        liveCaptureUnavailable: Boolean,
        cilRules: List<SynthesizedCilRule>,
        crossRomDiff: CrossRomComparisonResult?,
        vendorVsGsiGaps: List<VendorVsGsiContractGap>,
        hypotheses: MutableList<RankedHypothesis>,
        patches: MutableList<GsiPatchRecommendation>,
    ) {
        val brokenPropTargets = analysis.proprietaryExtensionAudit?.propTargetPathChecks
            ?.filter { !it.exists }
            .orEmpty()
        if (brokenPropTargets.isNotEmpty()) {
            val bad = brokenPropTargets.first()
            val candidateSysfs = DynamicEnrollmentTracer.prioritizeSysfsTargets(
                analysis.displayHbmPowerAod.hbmAndFodSysfsNodes
                    .filter { it.readable }
                    .map { it.path }
            ).take(4)
            hypotheses.add(
                RankedHypothesis(
                    id = "HYP_WRONG_HBM_PROP_PATH",
                    rank = 1,
                    confidenceScore = 0.96,
                    title = "Chemin sysfs HBM GSI invalide (${bad.propertyKey})",
                    explanation = "La propriété GSI ${bad.propertyKey}=${bad.configuredPath} pointe vers un fichier inexistant (ENOENT) alors que le noyau expose les nœuds FOD/HBM ${candidateSysfs.joinToString()}.",
                    supportingEvidence = listOf(
                        "${bad.propertyKey}=${bad.configuredPath} -> ENOENT",
                        "Nœuds sysfs détectés : ${candidateSysfs.ifEmpty { listOf("voir display_hbm_power_aod") }.joinToString()}",
                    ),
                    contradictingEvidence = emptyList(),
                    verificationCommand = "ls -la ${bad.configuredPath} ${candidateSysfs.firstOrNull().orEmpty()}",
                )
            )
            patches.add(
                GsiPatchRecommendation(
                    id = "PATCH_GSI_FIX_HBM_PROP",
                    priority = "CRITICAL",
                    targetPartitionScope = "system_ext / product prop",
                    title = "Corriger ${bad.propertyKey} vers le nœud HBM réel du panneau",
                    rationale = "Le pont HBM GSI échoue silencieusement parce que le chemin sysfs configuré n'existe pas sur cet appareil.",
                    patchType = "SYSTEM_EXT_PROP",
                    exactTarget = "/system_ext/etc/build.prop (${bad.propertyKey})",
                    proposedChange = "${bad.propertyKey}=${candidateSysfs.firstOrNull() ?: "/sys/devices/platform/soc/soc:qcom,dsi-display/hbm"}",
                    verificationSteps = listOf(
                        "Redémarrer et relancer FOD Analyzer pour confirmer hbm_sysfs_timeline[].changed_from_baseline == true",
                    ),
                )
            )
        }

        if (teeUnlabeledPersist) {
            hypotheses.add(
                RankedHypothesis(
                    id = "HYP_TEE_PERSIST_UNLABELED",
                    rank = 1,
                    confidenceScore = 0.95,
                    title = "Refus SELinux sur /mnt/vendor/persist bloquant le TEE (qseecomd)",
                    explanation = "qseecomd (u:r:tee:s0) reçoit avc: denied { search } sur /mnt/vendor/persist étiqueté u:object_r:unlabeled:s0 sous GSI, pouvant empêcher le chargement des données de calibration ou clés TA.",
                    supportingEvidence = analysis.selinuxPermissions.avcDenialsMatched.filter { it.contains("unlabeled") || it.contains("qseecomd") }.take(3),
                    contradictingEvidence = emptyList(),
                    verificationCommand = "ls -ldZ /mnt/vendor/persist; dmesg | grep -iE 'qseecomd|unlabeled'",
                )
            )
        }

        if (hasCallbackNullError) {
            hypotheses.add(
                RankedHypothesis(
                    id = "HYP_UDFPS_CALLBACK_NULL",
                    rank = 1,
                    confidenceScore = 0.94,
                    title = "Callback UDFPS/DisplayMode nul entre Settings, SystemUI et SurfaceFlinger",
                    explanation = "Les erreurs 'sendUdfpsPointerDown, callback null' et 'UdfpsDisplayMode: disable | onDisabled is null' montrent que SystemUI/Settings n'a pas enregistré de contrôleur Display/UDFPS valide pour ce capteur.",
                    supportingEvidence = analysis.dynamicEnrollmentTrace.binderErrorBreakdown.take(4),
                    contradictingEvidence = emptyList(),
                    verificationCommand = "logcat -d | grep -iE 'FingerprintCallback|UdfpsDisplayMode|BufferQueueProducer'",
                )
            )
        }

        if (!hasBiometricHal || analysis.nativeBinariesElf.missingDependenciesSummary.isNotEmpty()) {
            hypotheses.add(
                RankedHypothesis(
                    id = "HYP_HAL_BINDER_VNDK",
                    rank = 1,
                    confidenceScore = 0.92,
                    title = "Incompatibilité VNDK / interface HAL biométrique sur GSI",
                    explanation = "Le HAL fingerprint constructeur ne démarre pas ou échoue à charger ses bibliothèques ou à s'enregistrer auprès de servicemanager/hwservicemanager.",
                    supportingEvidence = listOfNotNull(
                        if (!hasBiometricHal) "Interface fingerprint absente de lshal/service list" else null,
                        if (analysis.nativeBinariesElf.missingDependenciesSummary.isNotEmpty()) "DT_NEEDED manquantes détectées" else null,
                    ),
                    contradictingEvidence = emptyList(),
                    verificationCommand = "lshal | grep fingerprint; service list | grep fingerprint; logcat -d | grep -iE 'fingerprint|linker'",
                )
            )
            patches.add(
                GsiPatchRecommendation(
                    id = "PATCH_GSI_VNDK_COMPAT",
                    priority = "HIGH",
                    targetPartitionScope = "system / system_ext",
                    title = "Activer la compatibilité VNDK/AIDL côté system_ext sans toucher au vendor",
                    rationale = "Permettre au HAL vendor existant de résoudre ses bibliothèques VNDK et s'enregistrer sous GSI.",
                    patchType = "SYSTEM_EXT_PROP_AND_VINTF_MATRIX",
                    exactTarget = "/system_ext/etc/build.prop & /system_ext/etc/vintf/compatibility_matrix.xml",
                    proposedChange = "Vérifier ro.vndk.version aligné avec /vendor/default.prop et déclarer la version HIDL/AIDL fingerprint vendor dans la matrice system_ext.",
                    verificationSteps = listOf(
                        "Comparer ro.vndk.version entre ROM Stock et GSI via cross_rom_diff",
                        "Vérifier l'apparition de android.hardware.biometrics.fingerprint dans lshal/service list",
                    ),
                )
            )
        }

        if (!hasUdfpsCoords || firstBreakpoint.stageId == "STAGE_2_FRAMEWORK_UDFPS_CONFIG" || firstBreakpoint.stageId == "STAGE_3_SYSTEMUI_OVERLAY") {
            hypotheses.add(
                RankedHypothesis(
                    id = "HYP_RRO_UDFPS_MISSING",
                    rank = 1,
                    confidenceScore = 0.88,
                    title = "Overlay RRO UDFPS/FOD absent ou ignoré par SystemUI GSI",
                    explanation = "Sous GSI AOSP, framework-res ou SystemUI ne dispose pas de l'overlay constructeur fournissant les coordonnées (X, Y, rayon) ni le mode UDFPS optique/ultrasonique.",
                    supportingEvidence = listOf("Absence ou incomplétude des paramètres config_udfps* dans cmd overlay dump"),
                    contradictingEvidence = emptyList(),
                    verificationCommand = "cmd overlay dump com.android.systemui | grep -i udfps",
                )
            )
            patches.add(
                GsiPatchRecommendation(
                    id = "PATCH_GSI_RRO_UDFPS",
                    priority = "CRITICAL",
                    targetPartitionScope = "system / product / system_ext overlay",
                    title = "Installer un RRO minimal SystemUI & Framework pour la géométrie UDFPS",
                    rationale = "Injecte les dimensions exactes (X, Y, rayon) et active l'UI UDFPS uniquement via un overlay RRO côté /product ou /system_ext.",
                    patchType = "RRO_OVERLAY_APK",
                    exactTarget = "/system_ext/overlay/TrebleFodOverlay.apk",
                    proposedChange = "Déclarer config_udfps_sensor_location (x, y, radius), config_biometricFrrNotificationEnabled et config_udfps_illumination_transition_ms.",
                    verificationSteps = listOf(
                        "Vérifier [x] devant l'overlay dans cmd overlay list",
                        "Confirmer les coordonnées via dumpsys fingerprint",
                    ),
                )
            )
        }

        if (analysis.dynamicEnrollmentTrace.enrollmentAttempted && !liveCaptureUnavailable && !hbmChanged && !hbmLogTriggered) {
            val hbmPaths = DynamicEnrollmentTracer.prioritizeSysfsTargets(
                analysis.displayHbmPowerAod.hbmAndFodSysfsNodes.map { it.path }
            ).take(3)
            hypotheses.add(
                RankedHypothesis(
                    id = "HYP_HBM_BRIDGE_MISSING",
                    rank = 1,
                    confidenceScore = 0.90,
                    title = "Absence de déclenchement HBM / illumination FOD par SystemUI ou Display HAL",
                    explanation = "Lors de l'appui tactile sur le capteur optique, aucun nœud sysfs HBM/FOD ni dimlayer SurfaceFlinger n'a basculé à l'état actif, empêchant le capteur optique de lire les crêtes digitales.",
                    supportingEvidence = listOf(
                        "Aucun changement détecté sur ${hbmPaths.ifEmpty { listOf("nœuds HBM") }} durant la capture",
                    ),
                    contradictingEvidence = emptyList(),
                    verificationCommand = "dumpsys SurfaceFlinger | grep -iE 'hbm|fod|dim'",
                )
            )
            patches.add(
                GsiPatchRecommendation(
                    id = "PATCH_GSI_HBM_SYSFS_BRIDGE",
                    priority = "CRITICAL",
                    targetPartitionScope = "system_ext / system",
                    title = "Configurer le pont HBM / Display FOD dans SystemUI / Treble",
                    rationale = "Sous GSI, le framework AOSP ne pilote pas les nœuds sysfs propriétaires constructeur (hbm, fod_ui, disp_param) sans UdfpsDisplayMode/bridge côté system_ext.",
                    patchType = "SYSTEM_EXT_UDFPS_HBM_BRIDGE",
                    exactTarget = hbmPaths.firstOrNull() ?: "UdfpsDisplayMode / persist.sys.phh.fod.*",
                    proposedChange = "Relier UdfpsController/UdfpsDisplayMode (ou propriété Treble/phh dédiée) au nœud sysfs HBM réel identifié, sans modifier vendor ni boot.",
                    verificationSteps = listOf(
                        "Relancer FOD Analyzer pendant un enrôlement et vérifier hbm_sysfs_timeline[].changed_from_baseline == true",
                    ),
                )
            )
        }

        val criticalCil = cilRules.filter { it.isFodTeeDisplayCritical }.take(8)
        if (criticalCil.isNotEmpty()) {
            hypotheses.add(
                RankedHypothesis(
                    id = "HYP_SELINUX_GSI_POLICY",
                    rank = 2,
                    confidenceScore = 0.87,
                    title = "Blocage SELinux entre domaine system/system_ext/tee et ressources FOD vendor",
                    explanation = "Des refus avc: denied empêchent le HAL, qseecomd (TEE) ou SystemUI d'accéder aux hwservices ou à /mnt/vendor/persist.",
                    supportingEvidence = criticalCil.map { it.cilStatement }.take(5),
                    contradictingEvidence = emptyList(),
                    verificationCommand = "dmesg | grep 'avc: denied' | grep -iE 'fingerprint|hbm|fod|tee|qseecom|IFingerprint'",
                )
            )
            patches.add(
                GsiPatchRecommendation(
                    id = "PATCH_GSI_SEPOLICY_SYSTEM_EXT",
                    priority = "HIGH",
                    targetPartitionScope = "system_ext/etc/selinux",
                    title = "Ajouter ${criticalCil.size} règle(s) CIL synthétisée(s) dans system_ext_sepolicy.cil",
                    rationale = "Autorise uniquement les permissions Binder/hwservice/persist strictement observées dans avc_cil_synthesized_rules sans affaiblir SELinux ni toucher à vendor.",
                    patchType = "SYSTEM_EXT_CIL_POLICY",
                    exactTarget = "/system_ext/etc/selinux/system_ext_sepolicy.cil",
                    proposedChange = criticalCil.joinToString("\n") { it.cilStatement },
                    verificationSteps = listOf(
                        "Vérifier que avc_denials_matched tombe à 0 après ajout des règles CIL dans system_ext",
                    ),
                )
            )
        }

        if (crossRomDiff != null && crossRomDiff.priorityGsiFixes.isNotEmpty()) {
            patches.add(
                GsiPatchRecommendation(
                    id = "PATCH_GSI_CROSS_ROM_DIFF",
                    priority = "CRITICAL",
                    targetPartitionScope = "system_ext / product",
                    title = "Aligner la configuration GSI sur la ROM fonctionnelle (${crossRomDiff.referenceRomClassification})",
                    rationale = "Écarts exacts détectés automatiquement par comparaison avec le dump de la ROM fonctionnelle.",
                    patchType = "CROSS_ROM_ALIGNMENT",
                    exactTarget = "/system_ext & /product overlays/props",
                    proposedChange = crossRomDiff.priorityGsiFixes.joinToString("\n"),
                    verificationSteps = listOf(
                        "Inspecter la section cross_rom_diff de fod_diagnostic_report.json pour vérifier la parité des propriétés, HAL et overlays",
                    ),
                )
            )
        }

        val extGap = vendorVsGsiGaps.firstOrNull { it.id == "GAP_HAL_VINTF_EXTENSION" }
        if (extGap != null) {
            hypotheses.add(
                RankedHypothesis(
                    id = "HYP_VENDOR_EXTENSION_CONTRACT_GAP",
                    rank = 1,
                    confidenceScore = 0.91,
                    title = "Rupture de contrat extension HAL / VINTF entre Vendor et GSI",
                    explanation = "${extGap.vendorExpectation} État GSI : ${extGap.gsiObservedState}",
                    supportingEvidence = listOf(extGap.blockingEffect, extGap.gsiObservedState),
                    contradictingEvidence = emptyList(),
                    verificationCommand = "lshal | grep -iE 'fingerprint|goodix|fpc'; dmesg | grep -i 'hwservice'",
                )
            )
            patches.add(
                GsiPatchRecommendation(
                    id = "PATCH_GSI_EXTENSION_CONTRACT",
                    priority = extGap.severity,
                    targetPartitionScope = "system_ext",
                    title = "Aligner les extensions HAL & VINTF côté system_ext vis-à-vis du vendor",
                    rationale = extGap.blockingEffect,
                    patchType = "SYSTEM_EXT_VINTF_AND_HWSERVICE",
                    exactTarget = "/system_ext/etc/vintf/compatibility_matrix.xml & /system_ext/etc/selinux/hwservice_contexts",
                    proposedChange = extGap.gsiActionableFix,
                    verificationSteps = listOf(
                        "Vérifier l'absence de 'not_registered_vintf (N)' dans lshal et 0 refus hwservice_manager",
                    ),
                )
            )
        }
    }

    private fun expectedTransitionFor(stageId: String): String = when (stageId) {
        "STAGE_1_HAL_AND_VINTF" -> "HAL fingerprint enregistré dans lshal/service list avec dépendances ELF résolues"
        "STAGE_2_FRAMEWORK_UDFPS_CONFIG" -> "FingerprintService expose une géométrie UDFPS valide"
        "STAGE_3_SYSTEMUI_OVERLAY" -> "SystemUI dispose des overlays UDFPS actifs"
        "STAGE_4_TOUCH_AND_GEOMETRY" -> "Appui tactile capturé dans la zone du capteur pendant l'enrôlement"
        "STAGE_5_ILLUMINATION_HBM_DISPLAY" -> "Activation HBM / illumination display lors de l'appui FOD"
        "STAGE_6_TEE_CHALLENGE_AND_HAL_ENROLL" -> "Challenge TEE généré et appel HAL enroll accepté sans erreur Binder"
        "STAGE_7_SENSOR_ACQUIRE_AND_CALLBACK" -> "Réception des callbacks de progression onEnrollResult"
        else -> "Transition nominale"
    }

    private fun buildChronologicalTimeline(
        trace: DynamicEnrollmentTrace,
        halSelfManagedHbmAndProgress: Boolean = false,
    ): List<TimelineEvent> {
        val events = mutableListOf<TimelineEvent>()
        var seq = 1

        trace.touchEventsCaptured.take(100).forEach { ev ->
            events.add(
                TimelineEvent(
                    sequenceIndex = seq++,
                    relativeMs = null,
                    rawTimestamp = ev.timestampSec,
                    sourceBuffer = "getevent",
                    layer = "Kernel Input",
                    stageTag = "STAGE_4_TOUCH",
                    severity = "INFO",
                    isKeyTransition = ev.code.contains("BTN_TOUCH"),
                    message = "${ev.device} ${ev.code}=${ev.value}",
                )
            )
        }
        trace.hbmSysfsTimeline.filter { it.changedFromBaseline }.take(80).forEach { sample ->
            events.add(
                TimelineEvent(
                    sequenceIndex = seq++,
                    relativeMs = sample.offsetMs,
                    rawTimestamp = "+${sample.offsetMs}ms",
                    sourceBuffer = "sysfs_poller",
                    layer = "Display / HBM Sysfs",
                    stageTag = "STAGE_5_HBM",
                    severity = "INFO",
                    isKeyTransition = true,
                    message = "${sample.path} -> ${sample.value}",
                )
            )
        }
        trace.logcatMatchedLines.take(220).forEach { line ->
            val lower = line.lowercase()
            val isBenignUiArtifact = halSelfManagedHbmAndProgress && (
                lower.contains("fingerprintcallback") ||
                    lower.contains("udfpsdisplaymode") ||
                    lower.contains("bufferqueueproducer") ||
                    lower.contains("surface failed to disconnect")
                )
            val isIrrelevantBinder = !DynamicEnrollmentTracer.isFodRelevantBinderLine(line, trace.resolvedPids)
            val sev = when {
                isIrrelevantBinder -> "INFO"
                isBenignUiArtifact -> "WARN"
                lower.contains("onerror") || lower.contains("denied") || lower.contains("failed") ||
                    lower.contains("callback null") || lower.contains("ondisabled is null") ||
                    lower.contains("error -19") -> "ERROR"
                lower.contains("warn") -> "WARN"
                else -> "INFO"
            }
            val stage = when {
                lower.contains("hbm") || lower.contains("dimlayer") || lower.contains("udfpsdisplaymode") || lower.contains("bufferqueue") -> "STAGE_5_HBM"
                lower.contains("challenge") || lower.contains("tee") || lower.contains("callback null") -> "STAGE_6_TEE"
                lower.contains("acquired") || lower.contains("enroll") -> "STAGE_7_CALLBACK"
                lower.contains("udfps") -> "STAGE_3_SYSTEMUI"
                else -> "FRAMEWORK_HAL"
            }
            events.add(
                TimelineEvent(
                    sequenceIndex = seq++,
                    relativeMs = null,
                    rawTimestamp = line.substringBefore(" ").take(24),
                    sourceBuffer = "logcat",
                    layer = stage,
                    stageTag = stage,
                    severity = sev,
                    isKeyTransition = sev == "ERROR" || lower.contains("onenroll") || lower.contains("onacquired") || lower.contains("hbm"),
                    message = line.take(300),
                )
            )
        }
        trace.dmesgDeltaMatchedLines.take(80).forEach { line ->
            events.add(
                TimelineEvent(
                    sequenceIndex = seq++,
                    relativeMs = null,
                    rawTimestamp = line.substringBefore("]").removePrefix("[").trim().take(24),
                    sourceBuffer = "dmesg",
                    layer = "Kernel",
                    stageTag = if (line.contains("avc:", true)) "SELINUX" else "KERNEL_FOD",
                    severity = if (line.contains("denied", true) || line.contains("err", true)) "ERROR" else "INFO",
                    isKeyTransition = true,
                    message = line.take(300),
                )
            )
        }
        return events
    }
}
