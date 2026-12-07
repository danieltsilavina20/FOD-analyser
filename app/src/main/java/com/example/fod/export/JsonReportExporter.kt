package com.example.fod.export

import com.example.fod.model.FodDiagnosticReport
import com.example.fod.model.FodSystemAnalysis
import com.example.fod.root.CommandRunner
import com.example.fod.root.ExportFileResult
import com.squareup.moshi.Moshi
import com.squareup.moshi.kotlin.reflect.KotlinJsonAdapterFactory

data class DualExportOutcome(
    val analysisFile: ExportFileResult,
    val reportFile: ExportFileResult,
) {
    val bothSucceeded: Boolean get() = analysisFile.success && reportFile.success
}

class JsonReportExporter(
    private val runner: CommandRunner,
    private val customMoshi: Moshi? = null,
) {
    private val moshi: Moshi by lazy {
        customMoshi ?: Moshi.Builder()
            .addLast(KotlinJsonAdapterFactory())
            .build()
    }

    fun serializeSystemAnalysis(analysis: FodSystemAnalysis): String {
        val adapter = moshi.adapter(FodSystemAnalysis::class.java)
            .indent("  ")
            .serializeNulls()
        return adapter.toJson(analysis)
    }

    fun serializeDiagnosticReport(report: FodDiagnosticReport): String {
        val adapter = moshi.adapter(FodDiagnosticReport::class.java)
            .indent("  ")
            .serializeNulls()
        return adapter.toJson(report)
    }

    suspend fun exportToSdcard(
        analysis: FodSystemAnalysis,
        report: FodDiagnosticReport,
    ): DualExportOutcome {
        val analysisJson = serializeSystemAnalysis(analysis)
        val reportJson = serializeDiagnosticReport(report)

        val res1 = runner.exportJsonToSdcard(FILE_SYSTEM_ANALYSIS, analysisJson)
        val res2 = runner.exportJsonToSdcard(FILE_DIAGNOSTIC_REPORT, reportJson)
        return DualExportOutcome(analysisFile = res1, reportFile = res2)
    }

    companion object {
        const val FILE_SYSTEM_ANALYSIS = "fod_system_analysis.json"
        const val FILE_DIAGNOSTIC_REPORT = "fod_diagnostic_report.json"
    }
}
