package com.example.fod.analyzer

import com.example.fod.model.CrossRomComparisonResult
import com.example.fod.model.FodSystemAnalysis
import com.example.fod.model.PropertyDiffEntry
import com.squareup.moshi.Moshi
import com.squareup.moshi.kotlin.reflect.KotlinJsonAdapterFactory

/**
 * Compares a working reference ROM's fod_system_analysis.json (even v1.0.0) against
 * the current (GSI) FodSystemAnalysis to pinpoint exact configuration, HAL, overlay,
 * property, sysfs, and SELinux divergences.
 */
object CrossRomDiffEngine {

    private val moshi: Moshi by lazy {
        Moshi.Builder()
            .addLast(KotlinJsonAdapterFactory())
            .build()
    }

    fun parseReferenceAnalysis(jsonText: String): FodSystemAnalysis? {
        return runCatching {
            val adapter = moshi.adapter(FodSystemAnalysis::class.java)
            val parsed = adapter.fromJson(jsonText) ?: return null
            if (parsed.documentType != "fod_system_analysis") return null
            parsed
        }.getOrNull()
    }

    fun compare(
        reference: FodSystemAnalysis,
        current: FodSystemAnalysis,
    ): CrossRomComparisonResult {
        val refProps = collectRelevantProps(reference)
        val curProps = collectRelevantProps(current)

        val missingInCurrent = linkedMapOf<String, String>()
        val changedProps = mutableListOf<PropertyDiffEntry>()
        for ((k, refVal) in refProps) {
            val curVal = curProps[k]
            if (curVal == null) {
                missingInCurrent[k] = refVal
            } else if (curVal != refVal) {
                changedProps.add(PropertyDiffEntry(key = k, referenceValue = refVal, currentValue = curVal))
            }
        }

        val refHals = reference.halVintfBinder.hidlInterfaces.map { it.interfaceName }.toSet()
        val curHals = current.halVintfBinder.hidlInterfaces.map { it.interfaceName }.toSet()
        val missingHals = (refHals - curHals).sorted()
        val extraHals = (curHals - refHals).sorted()

        val refAidl = reference.halVintfBinder.aidlServices.map { it.serviceName }.toSet()
        val curAidl = current.halVintfBinder.aidlServices.map { it.serviceName }.toSet()
        val missingAidl = (refAidl - curAidl).sorted()

        val refPkgs = reference.packagesOverlaysInit.biometricRelatedPackages.map { it.packageName }.toSet()
        val curPkgs = current.packagesOverlaysInit.biometricRelatedPackages.map { it.packageName }.toSet()
        val missingPkgs = (refPkgs - curPkgs).sorted()

        val refOverlays = reference.packagesOverlaysInit.overlayListMatched
            .filter { it.startsWith("[x]") }.map { it.removePrefix("[x]").trim() }.toSet()
        val curOverlays = current.packagesOverlaysInit.overlayListMatched
            .filter { it.startsWith("[x]") }.map { it.removePrefix("[x]").trim() }.toSet()
        val missingOverlays = (refOverlays - curOverlays).sorted()
        val extraOverlays = (curOverlays - refOverlays).sorted()

        val refSysfs = reference.displayHbmPowerAod.hbmAndFodSysfsNodes.associateBy { it.path }
        val curSysfs = current.displayHbmPowerAod.hbmAndFodSysfsNodes.associateBy { it.path }
        val sysfsDiffs = mutableListOf<String>()
        for (path in (refSysfs.keys + curSysfs.keys).sorted()) {
            val r = refSysfs[path]
            val c = curSysfs[path]
            when {
                r != null && c == null -> sysfsDiffs.add("Absent sur ROM courante : $path (ref readable=${r.readable}, val=${r.value})")
                r == null && c != null -> sysfsDiffs.add("Supplémentaire sur ROM courante : $path (readable=${c.readable}, val=${c.value})")
                r != null && c != null && (r.readable != c.readable || r.selinuxLabel != c.selinuxLabel) -> {
                    sysfsDiffs.add("Divergence sysfs $path : ref=(readable=${r.readable}, label=${r.selinuxLabel}) vs cur=(readable=${c.readable}, label=${c.selinuxLabel})")
                }
            }
        }

        val refCoords = reference.udfpsAndSensor.udfpsSensorLocations
            .mapNotNull { loc -> if (loc.xPx != null && loc.yPx != null && loc.radiusPx != null) "${loc.xPx},${loc.yPx},${loc.radiusPx}" else null }
            .distinct()
        val curCoords = current.udfpsAndSensor.udfpsSensorLocations
            .mapNotNull { loc -> if (loc.xPx != null && loc.yPx != null && loc.radiusPx != null) "${loc.xPx},${loc.yPx},${loc.radiusPx}" else null }
            .distinct()
        val udfpsDiffs = buildList {
            if (reference.udfpsAndSensor.sensorTypeInferred != current.udfpsAndSensor.sensorTypeInferred) {
                add("Type capteur : ref=${reference.udfpsAndSensor.sensorTypeInferred} vs cur=${current.udfpsAndSensor.sensorTypeInferred}")
            }
            if (refCoords != curCoords) {
                add("Coordonnées UDFPS : ref=${refCoords.ifEmpty { listOf("aucune") }} vs cur=${curCoords.ifEmpty { listOf("aucune") }}")
            }
            if (reference.udfpsAndSensor.systemUiUdfpsConfigs.size != current.udfpsAndSensor.systemUiUdfpsConfigs.size) {
                add("Configs SystemUI UDFPS : ref=${reference.udfpsAndSensor.systemUiUdfpsConfigs.size} entrées vs cur=${current.udfpsAndSensor.systemUiUdfpsConfigs.size} entrées")
            }
        }

        val refInitServices = extractInitServiceNames(reference)
        val curInitServices = extractInitServiceNames(current)
        val initDiffs = buildList {
            (refInitServices - curInitServices).sorted().forEach { add("Service init manquant : $it") }
            (curInitServices - refInitServices).sorted().forEach { add("Service init supplémentaire : $it") }
        }

        val refLabels = reference.selinuxPermissions.sysfsAndDevLabels.associate { it.path to (it.selinuxLabel ?: "none") }
        val curLabels = current.selinuxPermissions.sysfsAndDevLabels.associate { it.path to (it.selinuxLabel ?: "none") }
        val selinuxDiffs = mutableListOf<String>()
        for ((path, refLbl) in refLabels) {
            val curLbl = curLabels[path]
            if (curLbl != null && curLbl != refLbl) {
                selinuxDiffs.add("Label différent sur $path : ref=$refLbl vs cur=$curLbl")
            }
        }
        val curUnlabeledAvc = current.selinuxPermissions.avcDenialsMatched.filter { it.contains("unlabeled") }
        if (curUnlabeledAvc.isNotEmpty()) {
            selinuxDiffs.add("ROM courante contient ${curUnlabeledAvc.size} refus sur objet 'unlabeled' (ex: ${curUnlabeledAvc.first().take(160)})")
        }

        val fixes = buildPriorityFixes(
            missingInCurrent = missingInCurrent,
            changedProps = changedProps,
            missingHals = missingHals,
            extraHals = extraHals,
            missingPkgs = missingPkgs,
            missingOverlays = missingOverlays,
            selinuxDiffs = selinuxDiffs,
            current = current,
        )

        return CrossRomComparisonResult(
            referenceRomFingerprint = reference.metadata.buildFingerprint,
            referenceAndroidRelease = reference.metadata.androidRelease,
            referenceRomClassification = if (reference.metadata.isGsiDetected) "GSI / Treble" else "Stock / Custom ROM",
            missingInCurrentProperties = missingInCurrent,
            changedProperties = changedProps.take(80),
            missingHalInterfaces = missingHals,
            extraOrConflictingHalInterfaces = extraHals,
            missingAidlServices = missingAidl,
            missingPackages = missingPkgs,
            missingActiveOverlays = missingOverlays,
            extraActiveOverlays = extraOverlays,
            hbmSysfsDifferences = sysfsDiffs.take(40),
            udfpsGeometryDifferences = udfpsDiffs,
            initServiceDifferences = initDiffs.take(30),
            selinuxLabelDifferences = selinuxDiffs.take(30),
            priorityGsiFixes = fixes,
        )
    }

    private fun collectRelevantProps(analysis: FodSystemAnalysis): Map<String, String> {
        val merged = linkedMapOf<String, String>()
        merged.putAll(analysis.systemProperties.fingerprintProps)
        merged.putAll(analysis.systemProperties.fodUdfpsProps)
        merged.putAll(analysis.systemProperties.displayHbmProps)
        merged.putAll(analysis.systemProperties.aodDozeProps)
        merged.putAll(analysis.systemProperties.biometricProps)
        return merged
    }

    private fun extractInitServiceNames(analysis: FodSystemAnalysis): Set<String> {
        val out = linkedSetOf<String>()
        for (rc in analysis.packagesOverlaysInit.initRcFiles) {
            for (line in rc.rawContentExcerpt.lines()) {
                val t = line.trim()
                if (t.startsWith("service ")) {
                    val name = t.removePrefix("service ").trim().substringBefore(' ')
                    if (name.isNotBlank()) out.add(name)
                }
            }
        }
        return out
    }

    private fun buildPriorityFixes(
        missingInCurrent: Map<String, String>,
        changedProps: List<PropertyDiffEntry>,
        missingHals: List<String>,
        extraHals: List<String>,
        missingPkgs: List<String>,
        missingOverlays: List<String>,
        selinuxDiffs: List<String>,
        current: FodSystemAnalysis,
    ): List<String> {
        val fixes = mutableListOf<String>()

        current.proprietaryExtensionAudit?.propTargetPathChecks?.filter { !it.exists }?.forEach { badTarget ->
            val realNodes = current.displayHbmPowerAod.hbmAndFodSysfsNodes
                .filter { it.readable && (it.path.endsWith("/hbm") || it.path.endsWith("/fod_ui") || it.path.endsWith("/disp_param")) }
                .map { it.path }
            fixes.add(
                "CORRIGER PROPRIÉTÉ HBM : ${badTarget.propertyKey}=${badTarget.configuredPath} n'existe pas (ENOENT). " +
                    "Nœuds HBM réels détectés sur cet appareil : ${realNodes.ifEmpty { listOf("aucun lisible") }.joinToString()}"
            )
        }

        if (missingHals.isNotEmpty()) {
            fixes.add("HAL présents sur ROM fonctionnelle mais absents sur ROM courante : ${missingHals.joinToString()}")
        }
        if (extraHals.any { it.contains("oplus", true) || it.contains("oppo", true) }) {
            fixes.add("Conflit HAL détecté : désactiver les services compat étrangers (${extraHals.filter { it.contains("oplus", true) || it.contains("oppo", true) }.joinToString()})")
        }
        if (missingPkgs.isNotEmpty()) {
            fixes.add("Paquet(s) système/FOD présents sur la ROM fonctionnelle et absents ici : ${missingPkgs.joinToString()}")
        }
        if (missingOverlays.isNotEmpty()) {
            fixes.add("Overlays actifs sur la ROM fonctionnelle mais absents/inactifs ici : ${missingOverlays.take(8).joinToString()}")
        }
        if (missingInCurrent.isNotEmpty()) {
            val fodKeys = missingInCurrent.filterKeys {
                val kl = it.lowercase()
                kl.contains("fod") || kl.contains("udfps") || kl.contains("hbm") || kl.contains("fingerprint")
            }
            if (fodKeys.isNotEmpty()) {
                fixes.add("Propriétés FOD/HBM manquantes vs référence : ${fodKeys.entries.take(6).joinToString { "${it.key}=${it.value}" }}")
            }
        }
        if (changedProps.any { it.key.contains("hbm", true) || it.key.contains("fod", true) || it.key.contains("fingerprint", true) }) {
            val topChanged = changedProps.filter { it.key.contains("hbm", true) || it.key.contains("fod", true) || it.key.contains("fingerprint", true) }.take(5)
            fixes.add("Propriétés modifiées vs référence : ${topChanged.joinToString { "${it.key} (ref=${it.referenceValue} vs cur=${it.currentValue})" }}")
        }
        if (selinuxDiffs.isNotEmpty()) {
            fixes.add("Divergences SELinux/persist détectées : ${selinuxDiffs.first()}")
        }
        return fixes
    }
}
