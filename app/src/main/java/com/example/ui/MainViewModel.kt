package com.example.ui

import android.app.Application
import android.content.ComponentName
import android.content.Intent
import android.os.Build
import android.provider.Settings
import androidx.annotation.VisibleForTesting
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.fod.analyzer.CrossRomDiffEngine
import com.example.fod.analyzer.FodCausalAnalyzer
import com.example.fod.collector.DynamicEnrollmentTracer
import com.example.fod.collector.ElfAndVintfCollector
import com.example.fod.collector.StaticAuditSnapshot
import com.example.fod.collector.StaticSystemCollector
import com.example.fod.export.DualExportOutcome
import com.example.fod.export.JsonReportExporter
import com.example.fod.model.FodDiagnosticReport
import com.example.fod.model.FodSystemAnalysis
import com.example.fod.root.CommandRunner
import com.example.fod.root.RootCheckResult
import com.example.fod.root.SuCommandRunner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

sealed interface RootStatusUi {
    data object Checking : RootStatusUi
    data class Granted(val idOutput: String, val suPath: String?) : RootStatusUi
    data class Denied(val reason: String) : RootStatusUi
}

sealed interface AnalyzerPhase {
    data object Idle : AnalyzerPhase
    data class RunningStatic(val stepLabel: String, val progress: Float) : AnalyzerPhase
    data object AwaitingEnrollPopup : AnalyzerPhase
    data class CapturingLiveEnrollment(val launchMethod: String, val elapsedSec: Int) : AnalyzerPhase
    data object Finalizing : AnalyzerPhase
    data class Completed(val report: FodDiagnosticReport, val exportOutcome: DualExportOutcome) : AnalyzerPhase
    data class Error(val message: String) : AnalyzerPhase
}

data class AnalyzerUiState(
    val rootStatus: RootStatusUi = RootStatusUi.Checking,
    val storageGranted: Boolean = false,
    val deviceLabel: String = "${Build.MANUFACTURER} ${Build.MODEL}",
    val androidLabel: String = "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})",
    val isGsiSuspected: Boolean? = null,
    val previousCrashNotice: String? = null,
    val loadedReferenceRomLabel: String? = null,
    val referenceRomError: String? = null,
    val phase: AnalyzerPhase = AnalyzerPhase.Idle,
)

class MainViewModel(
    application: Application,
) : AndroidViewModel(application) {

    private var runner: CommandRunner = SuCommandRunner(application)
    private var causalAnalyzer: FodCausalAnalyzer = FodCausalAnalyzer()
    private var customExporter: JsonReportExporter? = null
    private val exporter: JsonReportExporter by lazy { customExporter ?: JsonReportExporter(runner) }
    private val staticCollector: StaticSystemCollector by lazy {
        StaticSystemCollector(
            context = getApplication(),
            runner = runner,
            elfAndVintfCollector = ElfAndVintfCollector(),
        )
    }
    private val dynamicTracer: DynamicEnrollmentTracer by lazy {
        DynamicEnrollmentTracer(runner)
    }

    @VisibleForTesting
    constructor(
        application: Application,
        runner: CommandRunner,
        causalAnalyzer: FodCausalAnalyzer = FodCausalAnalyzer(),
        exporter: JsonReportExporter = JsonReportExporter(runner),
    ) : this(application) {
        this.runner = runner
        this.causalAnalyzer = causalAnalyzer
        this.customExporter = exporter
    }

    private val _uiState = MutableStateFlow(
        AnalyzerUiState(
            storageGranted = runCatching { SuCommandRunner.hasStorageAccess(application) }.getOrDefault(false),
            previousCrashNotice = readAndClearLastCrash(application),
        )
    )
    val uiState: StateFlow<AnalyzerUiState> = _uiState.asStateFlow()

    private var lastRootCheck = RootCheckResult(false, "non vérifié", null)
    private var currentSnapshot: StaticAuditSnapshot? = null
    private var referenceAnalysis: FodSystemAnalysis? = null
    private var timerJob: Job? = null

    init {
        runCatching { refreshRootStatus() }
        runCatching { refreshStorageStatus() }
    }

    fun loadReferenceSystemAnalysis(jsonText: String, fileName: String?) {
        viewModelScope.launch {
            val parsed = withContext(Dispatchers.Default) {
                CrossRomDiffEngine.parseReferenceAnalysis(jsonText)
            }
            if (parsed != null) {
                referenceAnalysis = parsed
                val romTag = if (parsed.metadata.isGsiDetected) "GSI" else "Stock/Custom"
                val label = "${parsed.metadata.deviceCodename} • Android ${parsed.metadata.androidRelease} ($romTag)" +
                    (fileName?.let { " • $it" } ?: "")
                _uiState.update {
                    it.copy(
                        loadedReferenceRomLabel = label,
                        referenceRomError = null,
                    )
                }
            } else {
                _uiState.update {
                    it.copy(
                        referenceRomError = "Fichier invalide : sélectionnez un fod_system_analysis.json généré par FOD Analyzer.",
                    )
                }
            }
        }
    }

    fun clearReferenceSystemAnalysis() {
        referenceAnalysis = null
        _uiState.update {
            it.copy(loadedReferenceRomLabel = null, referenceRomError = null)
        }
    }

    fun refreshStorageStatus() {
        val granted = runCatching {
            SuCommandRunner.hasStorageAccess(getApplication())
        }.getOrDefault(false)
        _uiState.update { it.copy(storageGranted = granted) }
    }

    fun refreshRootStatus() {
        viewModelScope.launch {
            try {
                _uiState.update { it.copy(rootStatus = RootStatusUi.Checking) }
                val check = runner.checkRootAccess()
                lastRootCheck = check
                val gsiQuick = runner.execShell("getprop ro.product.system.name", 2_000L).stdout
                    .lowercase()
                    .let { it.contains("gsi") || it.contains("treble") || it.contains("aosp") }
                _uiState.update {
                    it.copy(
                        rootStatus = if (check.granted) {
                            RootStatusUi.Granted(check.idOutput, check.suPath)
                        } else {
                            RootStatusUi.Denied(check.idOutput)
                        },
                        isGsiSuspected = gsiQuick,
                    )
                }
            } catch (t: Throwable) {
                _uiState.update {
                    it.copy(rootStatus = RootStatusUi.Denied(t.message ?: t.javaClass.simpleName))
                }
            }
        }
    }

    fun startFullAnalysis() {
        if (_uiState.value.phase is AnalyzerPhase.RunningStatic ||
            _uiState.value.phase is AnalyzerPhase.Finalizing
        ) return

        viewModelScope.launch {
            try {
                val root = runner.checkRootAccess()
                lastRootCheck = root
                _uiState.update {
                    it.copy(
                        previousCrashNotice = null,
                        rootStatus = if (root.granted) {
                            RootStatusUi.Granted(root.idOutput, root.suPath)
                        } else {
                            RootStatusUi.Denied(root.idOutput)
                        },
                        phase = AnalyzerPhase.RunningStatic("Initialisation de l'audit en lecture seule…", 0.05f),
                    )
                }

                val snapshot = staticCollector.collectAll(root) { step, progress ->
                    _uiState.update {
                        it.copy(phase = AnalyzerPhase.RunningStatic(step, progress))
                    }
                }
                currentSnapshot = snapshot
                _uiState.update {
                    it.copy(
                        isGsiSuspected = snapshot.metadata.isGsiDetected,
                        phase = AnalyzerPhase.AwaitingEnrollPopup,
                    )
                }
            } catch (t: Throwable) {
                _uiState.update {
                    it.copy(
                        phase = AnalyzerPhase.Error(
                            "${t.javaClass.simpleName}: ${t.message ?: "Erreur lors de la collecte statique"}",
                        )
                    )
                }
            }
        }
    }

    fun beginLiveEnrollmentCapture(launchEnrollmentActivity: (Intent) -> Boolean) {
        val snapshot = currentSnapshot ?: return
        viewModelScope.launch {
            try {
                val captureDir = File(getApplication<Application>().filesDir, "live_capture")
                dynamicTracer.startCapture(snapshot, captureDir)

                val (method, launched) = tryOpenSystemEnrollment(launchEnrollmentActivity)
                dynamicTracer.recordEnrollmentLaunch(method, launched)

                _uiState.update {
                    it.copy(phase = AnalyzerPhase.CapturingLiveEnrollment(method, 0))
                }
                timerJob?.cancel()
                timerJob = viewModelScope.launch {
                    var sec = 0
                    while (isActive) {
                        delay(1_000L)
                        sec++
                        _uiState.update { state ->
                            if (state.phase is AnalyzerPhase.CapturingLiveEnrollment) {
                                state.copy(phase = state.phase.copy(elapsedSec = sec))
                            } else {
                                state
                            }
                        }
                    }
                }
            } catch (t: Throwable) {
                _uiState.update {
                    it.copy(
                        phase = AnalyzerPhase.Error(
                            "${t.javaClass.simpleName}: ${t.message ?: "Erreur lors de l'ouverture de l'enrôlement"}",
                        )
                    )
                }
            }
        }
    }

    fun finishCaptureAndGenerateReports(enrollmentAttempted: Boolean) {
        val snapshot = currentSnapshot ?: return
        if (_uiState.value.phase is AnalyzerPhase.Finalizing) return

        timerJob?.cancel()
        timerJob = null

        viewModelScope.launch {
            try {
                _uiState.update { it.copy(phase = AnalyzerPhase.Finalizing) }
                val trace = dynamicTracer.stopAndBuildTrace(snapshot, enrollmentAttempted)

                val fullAnalysis = FodSystemAnalysis(
                    metadata = snapshot.metadata,
                    systemProperties = snapshot.systemProperties,
                    udfpsAndSensor = snapshot.udfpsAndSensor,
                    halVintfBinder = snapshot.halVintfBinder,
                    nativeBinariesElf = snapshot.nativeBinariesElf,
                    packagesOverlaysInit = snapshot.packagesOverlaysInit,
                    selinuxPermissions = snapshot.selinuxPermissions,
                    displayHbmPowerAod = snapshot.displayHbmPowerAod,
                    dynamicEnrollmentTrace = trace,
                    collectorExecutionLog = snapshot.collectorLog,
                    proprietaryExtensionAudit = snapshot.proprietaryExtensionAudit,
                    teeDetailedAudit = snapshot.teeDetailedAudit,
                )

                val refSnapshot = referenceAnalysis
                val diagnosticReport = withContext(Dispatchers.Default) {
                    causalAnalyzer.analyze(fullAnalysis, refSnapshot)
                }
                val exportOutcome = exporter.exportToSdcard(fullAnalysis, diagnosticReport)

                _uiState.update {
                    it.copy(phase = AnalyzerPhase.Completed(diagnosticReport, exportOutcome))
                }
            } catch (t: Throwable) {
                _uiState.update {
                    it.copy(
                        phase = AnalyzerPhase.Error(
                            "${t.javaClass.simpleName}: ${t.message ?: "Erreur lors de la corrélation/export"}",
                        )
                    )
                }
            }
        }
    }

    fun onEnrollmentIntentBounced() {
        if (_uiState.value.phase !is AnalyzerPhase.CapturingLiveEnrollment) return
        viewModelScope.launch {
            val (method, ok) = tryOpenEnrollmentViaRootShell()
            dynamicTracer.recordEnrollmentLaunch(method, ok)
            _uiState.update { state ->
                val cur = state.phase
                if (cur is AnalyzerPhase.CapturingLiveEnrollment) {
                    state.copy(phase = cur.copy(launchMethod = "$method (${if (ok) "ok" else "fallback"})"))
                } else state
            }
        }
    }

    fun reopenEnrollmentSettings(launchActivity: (Intent) -> Boolean) {
        if (_uiState.value.phase !is AnalyzerPhase.CapturingLiveEnrollment) return
        viewModelScope.launch {
            val (method, ok) = tryOpenSystemEnrollment(launchActivity)
            dynamicTracer.recordEnrollmentLaunch(method, ok)
            _uiState.update { state ->
                val cur = state.phase
                if (cur is AnalyzerPhase.CapturingLiveEnrollment) {
                    state.copy(phase = cur.copy(launchMethod = method))
                } else state
            }
        }
    }

    fun resetToIdle() {
        timerJob?.cancel()
        _uiState.update { it.copy(phase = AnalyzerPhase.Idle, previousCrashNotice = null) }
    }

    private suspend fun tryOpenSystemEnrollment(
        launchActivity: (Intent) -> Boolean,
    ): Pair<String, Boolean> {
        val candidates = buildList {
            @Suppress("DEPRECATION")
            add("ACTION_FINGERPRINT_ENROLL" to Intent(Settings.ACTION_FINGERPRINT_ENROLL))
            add(
                "SETTINGS_FP_ENROLL_INTRO" to Intent().setComponent(
                    ComponentName(
                        "com.android.settings",
                        "com.android.settings.biometrics.fingerprint.FingerprintEnrollIntroduction",
                    )
                )
            )
            add(
                "SETTINGS_FP_SETTINGS" to Intent().setComponent(
                    ComponentName(
                        "com.android.settings",
                        "com.android.settings.biometrics.fingerprint.FingerprintSettings",
                    )
                )
            )
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                add(
                    "ACTION_BIOMETRIC_ENROLL" to Intent(Settings.ACTION_BIOMETRIC_ENROLL).apply {
                        putExtra(
                            Settings.EXTRA_BIOMETRIC_AUTHENTICATORS_ALLOWED,
                            android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG,
                        )
                    }
                )
            }
            add("ACTION_SECURITY_SETTINGS" to Intent(Settings.ACTION_SECURITY_SETTINGS))
        }

        for ((label, intent) in candidates) {
            if (launchActivity(intent)) {
                delay(650L)
                val resumed = runner.execRoot(
                    "dumpsys activity activities 2>/dev/null | grep -iE 'ResumedActivity|topResumedActivity' | head -n 4 || true",
                    2_500L,
                ).stdout
                if (resumed.contains("com.android.settings", ignoreCase = true) ||
                    resumed.contains("fingerprint", ignoreCase = true) ||
                    resumed.contains("biometric", ignoreCase = true) ||
                    resumed.contains("ConfirmLock", ignoreCase = true)
                ) {
                    return label to true
                }
            }
        }

        return tryOpenEnrollmentViaRootShell()
    }

    private suspend fun tryOpenEnrollmentViaRootShell(): Pair<String, Boolean> {
        val rootCommands = listOf(
            "ROOT_AM_FP_ENROLL" to "am start --user 0 -a android.settings.FINGERPRINT_ENROLL",
            "ROOT_AM_FP_INTRO" to "am start --user 0 -n com.android.settings/.biometrics.fingerprint.FingerprintEnrollIntroduction",
            "ROOT_AM_FP_SETTINGS" to "am start --user 0 -n com.android.settings/.biometrics.fingerprint.FingerprintSettings",
            "ROOT_AM_SECURITY" to "am start --user 0 -a android.settings.SECURITY_SETTINGS",
        )
        for ((label, cmd) in rootCommands) {
            val res = runner.execRoot(cmd, 4_000L)
            val out = (res.stdout + "\n" + res.stderr).lowercase()
            if (res.isSuccess && !out.contains("error:") && !out.contains("unable to resolve")) {
                return label to true
            }
        }
        return "ROOT_AM_FAILED" to false
    }

    companion object {
        private fun readAndClearLastCrash(app: Application): String? {
            return runCatching {
                val f = File(app.filesDir, "last_crash.txt")
                if (f.exists()) {
                    val txt = f.readText().take(600)
                    f.delete()
                    txt.ifBlank { null }
                } else null
            }.getOrNull()
        }
    }
}
