package com.example.fod.analyzer

import com.example.fod.model.CausalStageResult
import com.example.fod.model.ComparisonSignature
import com.example.fod.model.ComponentAnomaly
import com.example.fod.model.DiagnosticMetadata
import com.example.fod.model.EpistemicStatus
import com.example.fod.model.ExecutiveSummary
import com.example.fod.model.FirstBreakpointAnalysis
import com.example.fod.model.FodDiagnosticReport
import com.example.fod.model.FodSystemAnalysis
import com.example.fod.model.GsiPatchRecommendation
import com.example.fod.model.InaccessibleItem
import com.example.fod.model.RankedHypothesis
import com.example.fod.model.TimelineEvent
import com.example.fod.model.VerifiedFact
import com.example.fod.root.SuCommandRunner

/**
 * Deterministic 100% offline causal inference engine for FOD / UDFPS diagnostics.
 * Separates VERIFIED_FACT, HYPOTHESIS, and INACCESSIBLE items and detects the first
 * breakpoint across the 7-stage FOD hardware/software contract.
 */
class FodCausalAnalyzer {

    fun analyze(analysis: FodSystemAnalysis): FodDiagnosticReport {
        val verifiedFacts = mutableListOf<VerifiedFact>()
        val inaccessibleItems = mutableListOf<InaccessibleItem>()
        val anomalies = mutableListOf<ComponentAnomaly>()
        val hypotheses = mutableListOf<RankedHypothesis>()
        val patches = mutableListOf<GsiPatchRecommendation>()

        // 1. Collect Inaccessible Items transparently from collector log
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
                statement = if (analysis.metadata.isGsiDetected) "Image GSI / Treble détectée" else "ROM Stock / Constructeur détectée",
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
            p.contains("fingerprint") || p.contains("biometrics") || p.contains("goodix") || p.contains("fpc") || p.contains("silead") || p.contains("egis")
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

        // UDFPS config checks
        val hasUdfpsCoords = analysis.udfpsAndSensor.udfpsSensorLocations.any { it.xPx != null && it.yPx != null } ||
            analysis.udfpsAndSensor.frameworkResUdfpsConfigs.isNotEmpty() ||
            analysis.udfpsAndSensor.systemUiUdfpsConfigs.isNotEmpty() ||
            analysis.udfpsAndSensor.sensorTypeInferred.startsWith("UDFPS_")

        verifiedFacts.add(
            VerifiedFact(
                id = "FACT_UDFPS_CONFIG",
                category = "udfps",
                statement = if (hasUdfpsCoords) "Configuration UDFPS présente (${analysis.udfpsAndSensor.sensorTypeInferred})" else "Aucune géométrie ou configuration UDFPS trouvée dans dumpsys/overlays",
                exactPathOrKey = "dumpsys fingerprint / props / overlays",
                observedValue = analysis.udfpsAndSensor.udfpsSensorLocations.firstOrNull()?.rawLine ?: analysis.udfpsAndSensor.sensorTypeInferred,
                evidenceRef = "udfps_and_sensor",
            )
        )

        // SELinux AVC denials
        val avcDenials = analysis.selinuxPermissions.avcDenialsMatched
        if (avcDenials.isNotEmpty()) {
            verifiedFacts.add(
                VerifiedFact(
                    id = "FACT_SELINUX_AVC",
                    category = "selinux",
                    statement = "${avcDenials.size} refus SELinux avc: denied liés à la biométrie/FOD/HBM détectés",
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
                    details = "Refus SELinux détectés (${avcDenials.size}) pouvant bloquer le HAL, les sysfs HBM ou SystemUI.",
                    evidenceRefs = listOf("selinux_permissions.avc_denials_matched"),
                )
            )
        }

        // Dynamic trace evaluation
        val trace = analysis.dynamicEnrollmentTrace
        val timeline = buildChronologicalTimeline(trace)
        val hasTouch = trace.touchEventsCaptured.isNotEmpty() ||
            trace.logcatMatchedLines.any { it.contains("fingerdown", true) || it.contains("onPointerDown", true) || it.contains("udfps", true) }
        val hbmChanged = trace.hbmSysfsTimeline.any { it.changedFromBaseline }
        val hbmLogTriggered = trace.logcatMatchedLines.any { l ->
            val ll = l.lowercase()
            ll.contains("hbm") || ll.contains("lhbm") || ll.contains("dimlayer") || ll.contains("illumination") || ll.contains("fod_status") || ll.contains("udfpsoverlay")
        } || trace.dmesgDeltaMatchedLines.any { it.contains("hbm", true) || it.contains("fod", true) } ||
            trace.duringEnrollSurfaceFlingerDump.lowercase().let { sf ->
                sf.contains("udfps") || sf.contains("fod") || sf.contains("hbm") || sf.contains("dim")
            }

        val hasChallenge = trace.challengeEvents.isNotEmpty() ||
            trace.logcatMatchedLines.any { it.contains("generateChallenge", true) || it.contains("preEnroll", true) }
        val hasAcquireOrSuccess = trace.enrollCallbacks.any {
            it.contains("onAcquired", true) || it.contains("onEnrollResult", true) || it.contains("remaining=", true)
        }
        val hasEnrollSuccess = trace.logcatMatchedLines.any {
            it.contains("remaining=0", true) || it.contains("EnrollResult", true) && it.contains("remaining: 0", true)
        }
        val hasEnrollError = trace.errorCallbacks.isNotEmpty()

        // 3. Evaluate 7 Causal Stages
        val stage1Ok = hasBiometricHal && hasBioProcess && missingElfDeps.isEmpty()
        val stage2Ok = analysis.udfpsAndSensor.hasFingerprintFeature && hasUdfpsCoords
        val stage3Ok = analysis.packagesOverlaysInit.biometricRelatedPackages.any { it.packageName.contains("systemui") } &&
            (analysis.udfpsAndSensor.systemUiUdfpsConfigs.isNotEmpty() ||
                analysis.udfpsAndSensor.systemUiServiceDumpExcerpt.isNotBlank() ||
                analysis.packagesOverlaysInit.overlayListMatched.isNotEmpty() ||
                hasUdfpsCoords)
        val stage4Ok = !trace.enrollmentAttempted || hasTouch
        val stage5Ok = !trace.enrollmentAttempted || hbmChanged || hbmLogTriggered
        val stage6Ok = !trace.enrollmentAttempted || (hasChallenge && !hasEnrollError) || hasAcquireOrSuccess
        val stage7Ok = !trace.enrollmentAttempted || hasAcquireOrSuccess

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
                    stage4Ok -> "PASS"
                    else -> "FAIL"
                },
                epistemicStatus = if (trace.enrollmentAttempted) EpistemicStatus.VERIFIED_FACT else EpistemicStatus.INACCESSIBLE,
                observation = when {
                    !trace.enrollmentAttempted -> "Enrôlement réel non exécuté."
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
                    stage5Ok -> "PASS"
                    else -> "FAIL"
                },
                epistemicStatus = when {
                    !trace.enrollmentAttempted -> EpistemicStatus.INACCESSIBLE
                    analysis.displayHbmPowerAod.hbmAndFodSysfsNodes.isEmpty() && !hbmLogTriggered -> EpistemicStatus.HYPOTHESIS
                    else -> EpistemicStatus.VERIFIED_FACT
                },
                observation = when {
                    !trace.enrollmentAttempted -> "Enrôlement réel non exécuté."
                    hbmChanged -> "Transition sysfs HBM/luminosité observée (${trace.hbmSysfsTimeline.count { it.changedFromBaseline }} échantillons modifiés)."
                    hbmLogTriggered -> "Activité HBM/dimlayer observée dans les logs Display/SystemUI."
                    else -> "Aucune activation HBM ou nœud FOD sysfs modifié pendant l'appui tactile."
                },
                evidenceRefs = listOf("display_hbm_power_aod", "dynamic_enrollment_trace.hbm_sysfs_timeline"),
            ),
            CausalStageResult(
                stageIndex = 6,
                stageId = "STAGE_6_TEE_CHALLENGE_AND_HAL_ENROLL",
                layer = "TEE / FingerprintService / Binder",
                status = when {
                    !trace.enrollmentAttempted -> "SKIPPED"
                    stage6Ok -> "PASS"
                    else -> "FAIL"
                },
                epistemicStatus = EpistemicStatus.VERIFIED_FACT,
                observation = when {
                    !trace.enrollmentAttempted -> "Enrôlement réel non exécuté."
                    hasEnrollError -> "Erreur(s) capturée(s) durant l'enrôlement : ${trace.errorCallbacks.firstOrNull()}"
                    hasChallenge -> "Challenge TEE / appel enroll observé (${trace.challengeEvents.size} événements)."
                    else -> "Aucun challenge TEE ni callback HAL enroll observé dans la trace."
                },
                evidenceRefs = listOf("dynamic_enrollment_trace.challenge_events", "dynamic_enrollment_trace.error_callbacks"),
            ),
            CausalStageResult(
                stageIndex = 7,
                stageId = "STAGE_7_SENSOR_ACQUIRE_AND_CALLBACK",
                layer = "Capteur FOD & Callbacks",
                status = when {
                    !trace.enrollmentAttempted -> "SKIPPED"
                    stage7Ok -> "PASS"
                    else -> "FAIL"
                },
                epistemicStatus = EpistemicStatus.VERIFIED_FACT,
                observation = when {
                    !trace.enrollmentAttempted -> "Enrôlement réel non exécuté."
                    hasEnrollSuccess -> "Enrôlement complété (remaining=0) avec callbacks HAL valides."
                    hasAcquireOrSuccess -> "Callbacks onAcquired/onEnrollResult reçus (${trace.enrollCallbacks.size} lignes)."
                    else -> "Aucun callback d'acquisition capteur reçu pendant l'enrôlement."
                },
                evidenceRefs = listOf("dynamic_enrollment_trace.enroll_callbacks"),
            ),
        )

        // 4. Identify First Breakpoint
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

        // 5. Generate Ranked Hypotheses & GSI Minimal Patch Recommendations (zero vendor/boot edits)
        buildHypothesesAndGsiPatches(
            analysis = analysis,
            firstBreakpoint = firstBreakpoint,
            hasBiometricHal = hasBiometricHal,
            hasUdfpsCoords = hasUdfpsCoords,
            hbmChanged = hbmChanged,
            hbmLogTriggered = hbmLogTriggered,
            avcDenials = avcDenials,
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
            hasEnrollError -> "ENROLL_WITH_ERRORS"
            else -> "FOD_CHAIN_OPERATIONAL"
        }

        val outcome = when {
            !trace.enrollmentAttempted -> "NOT_ATTEMPTED"
            hasEnrollSuccess -> "SUCCESS"
            hasAcquireOrSuccess && !hasEnrollError -> "PARTIAL_ACQUIRED"
            hasEnrollError -> "FAILED_WITH_CALLBACK_ERROR"
            else -> "NO_SENSOR_RESPONSE"
        }

        val summaryFr = if (firstBreakpoint.breakpointDetected) {
            "Point de rupture identifié à l'étage ${firstBreakpoint.stageId} (${firstBreakpoint.layer}) : ${firstBreakpoint.rootCauseSummary}"
        } else {
            "Chaîne FOD vérifiée sans point de rupture bloquant (${verifiedFacts.size} faits vérifiés, ${hypotheses.size} pistes)."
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
            verifiedFacts = verifiedFacts,
            inaccessibleInformation = inaccessibleItems,
            anomaliesAndDependencies = anomalies,
            hypothesesRanked = hypotheses.sortedByDescending { it.confidenceScore }.mapIndexed { idx, h -> h.copy(rank = idx + 1) },
            gsiMinimalPatchRecommendations = patches,
            comparisonSignature = signature,
        )
    }

    private fun buildHypothesesAndGsiPatches(
        analysis: FodSystemAnalysis,
        firstBreakpoint: FirstBreakpointAnalysis,
        hasBiometricHal: Boolean,
        hasUdfpsCoords: Boolean,
        hbmChanged: Boolean,
        hbmLogTriggered: Boolean,
        avcDenials: List<String>,
        hypotheses: MutableList<RankedHypothesis>,
        patches: MutableList<GsiPatchRecommendation>,
    ) {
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
                        "Comparer ro.vndk.version entre ROM Stock et GSI via comparison_signature",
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

        if (analysis.dynamicEnrollmentTrace.enrollmentAttempted && !hbmChanged && !hbmLogTriggered) {
            val hbmPaths = analysis.displayHbmPowerAod.hbmAndFodSysfsNodes.map { it.path }.take(3)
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
                    rationale = "Sous GSI, le framework AOSP ne pilote pas les nœuds sysfs propriétaires constructeur (hbm, fod_status, dimlayer_hbm, notify_fppress) sans UdfpsDisplayMode/bridge côté system_ext.",
                    patchType = "SYSTEM_EXT_UDFPS_HBM_BRIDGE",
                    exactTarget = hbmPaths.firstOrNull() ?: "UdfpsDisplayMode / persist.sys.phh.fod.*",
                    proposedChange = "Relier UdfpsController/UdfpsDisplayMode (ou propriété Treble/phh dédiée) au nœud sysfs HBM identifié lors du diff Stock vs GSI, sans modifier vendor ni boot.",
                    verificationSteps = listOf(
                        "Relancer FOD Analyzer pendant un enrôlement et vérifier hbm_sysfs_timeline[].changed_from_baseline == true",
                    ),
                )
            )
        }

        if (avcDenials.isNotEmpty()) {
            hypotheses.add(
                RankedHypothesis(
                    id = "HYP_SELINUX_GSI_POLICY",
                    rank = 2,
                    confidenceScore = 0.85,
                    title = "Blocage SELinux entre domaine system/system_ext et ressources FOD vendor",
                    explanation = "Des refus avc: denied empêchent SystemUI ou system_server d'accéder aux services HAL ou aux nœuds sysfs HBM/tactiles.",
                    supportingEvidence = avcDenials.take(5),
                    contradictingEvidence = emptyList(),
                    verificationCommand = "dmesg | grep 'avc: denied' | grep -iE 'fingerprint|hbm|fod|sysfs'",
                )
            )
            patches.add(
                GsiPatchRecommendation(
                    id = "PATCH_GSI_SEPOLICY_SYSTEM_EXT",
                    priority = "HIGH",
                    targetPartitionScope = "system_ext/etc/selinux",
                    title = "Ajouter les règles sepolicy minimales dans system_ext (plat_sepolicy / system_ext_sepolicy)",
                    rationale = "Autorise uniquement les permissions Binder/sysfs strictement observées dans avc_denials_matched sans affaiblir SELinux ni toucher à vendor.",
                    patchType = "SYSTEM_EXT_CIL_POLICY",
                    exactTarget = "/system_ext/etc/selinux/system_ext_sepolicy.cil",
                    proposedChange = "Générer des règles allow ciblées à partir des lignes avc: denied extraites dans fod_system_analysis.json.",
                    verificationSteps = listOf(
                        "Vérifier que avc_denials_matched tombe à 0 après application du correctif system_ext",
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
        "STAGE_6_TEE_CHALLENGE_AND_HAL_ENROLL" -> "Challenge TEE généré et appel HAL enroll accepté sans erreur"
        "STAGE_7_SENSOR_ACQUIRE_AND_CALLBACK" -> "Réception des callbacks onAcquired / onEnrollResult"
        else -> "Transition nominale"
    }

    private fun buildChronologicalTimeline(trace: com.example.fod.model.DynamicEnrollmentTrace): List<TimelineEvent> {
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
        trace.logcatMatchedLines.take(200).forEach { line ->
            val lower = line.lowercase()
            val sev = when {
                lower.contains("error") || lower.contains("denied") || lower.contains("failed") -> "ERROR"
                lower.contains("warn") -> "WARN"
                else -> "INFO"
            }
            val stage = when {
                lower.contains("hbm") || lower.contains("dimlayer") -> "STAGE_5_HBM"
                lower.contains("challenge") || lower.contains("tee") -> "STAGE_6_TEE"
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
