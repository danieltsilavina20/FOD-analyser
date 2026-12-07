package com.example.fod.analyzer

import com.example.fod.collector.DeepFodExtensionCollector
import com.example.fod.model.ParsedAvcDenial
import com.example.fod.model.SelinuxAndPermissionsInventory
import com.example.fod.model.SynthesizedCilRule

/**
 * Pure offline avc: denied -> SELinux CIL rule synthesizer.
 * Aggregates duplicate denials by (scontext_type, tcontext_type, tclass) and unions
 * their requested permissions into valid CIL allow statements for system_ext sepolicy.
 */
object SelinuxCilSynthesizer {

    private data class RuleKey(
        val sType: String,
        val tType: String,
        val tClass: String,
    )

    private class RuleAccumulator(
        val critical: Boolean,
        val rawSample: String,
    ) {
        val perms = linkedSetOf<String>()
        val targetNames = linkedSetOf<String>()
        var count: Int = 0
        var isCritical: Boolean = critical
    }

    fun synthesize(inventory: SelinuxAndPermissionsInventory): List<SynthesizedCilRule> {
        val parsed = if (inventory.parsedAvcDenials.isNotEmpty()) {
            inventory.parsedAvcDenials
        } else {
            inventory.avcDenialsMatched.mapNotNull { DeepFodExtensionCollector.parseAvcDenialLine(it) }
        }
        return synthesizeFromParsed(parsed)
    }

    fun synthesizeFromParsed(parsedDenials: List<ParsedAvcDenial>): List<SynthesizedCilRule> {
        if (parsedDenials.isEmpty()) return emptyList()
        val grouped = linkedMapOf<RuleKey, RuleAccumulator>()

        for (d in parsedDenials) {
            val sType = extractSelinuxType(d.scontext)
            val tType = extractSelinuxType(d.tcontext)
            if (sType.isBlank() || tType.isBlank() || d.tclass.isBlank()) continue

            val key = RuleKey(sType, tType, d.tclass)
            val acc = grouped.getOrPut(key) {
                RuleAccumulator(critical = d.isFodTeeDisplayCritical, rawSample = d.rawLine)
            }
            acc.count++
            if (d.isFodTeeDisplayCritical) acc.isCritical = true
            acc.perms.addAll(d.permissions)
            d.targetName?.takeIf { it.isNotBlank() }?.let {
                if (acc.targetNames.size < 6) acc.targetNames.add(it)
            }
        }

        return grouped.entries
            .map { (key, acc) ->
                val sortedPerms = acc.perms.sorted()
                val permsExpr = sortedPerms.joinToString(" ")
                val cil = "(allow ${key.sType} ${key.tType} (${key.tClass} ($permsExpr)))"
                SynthesizedCilRule(
                    cilStatement = cil,
                    scontext = key.sType,
                    tcontext = key.tType,
                    tclass = key.tClass,
                    permissions = sortedPerms,
                    isFodTeeDisplayCritical = acc.isCritical,
                    occurrenceCount = acc.count,
                    sampleTargetNames = acc.targetNames.toList(),
                    sampleRawAvc = acc.rawSample,
                )
            }
            .sortedWith(
                compareByDescending<SynthesizedCilRule> { it.isFodTeeDisplayCritical }
                    .thenByDescending { it.occurrenceCount }
                    .thenBy { it.cilStatement }
            )
            .take(60)
    }

    fun extractSelinuxType(context: String): String {
        // Format: u:r:hal_fingerprint_default:s0 or u:object_r:unlabeled:s0:c123
        val parts = context.trim().split(':')
        return if (parts.size >= 3) parts[2] else context.trim()
    }
}
