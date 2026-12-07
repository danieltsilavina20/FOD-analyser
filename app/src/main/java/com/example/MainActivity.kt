package com.example

import android.Manifest
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.runtime.getValue
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.ui.AnalyzerPhase
import com.example.ui.MainScreen
import com.example.ui.MainViewModel
import com.example.ui.theme.FodAnalyzerTheme
import java.io.ByteArrayOutputStream
import java.io.File

class MainActivity : ComponentActivity() {

    private val viewModel: MainViewModel by viewModels {
        object : ViewModelProvider.Factory {
            @Suppress("UNCHECKED_CAST")
            override fun <T : ViewModel> create(modelClass: Class<T>): T {
                return MainViewModel(application) as T
            }
        }
    }

    private var enrollLaunchedAtMs: Long = 0L

    private val enrollLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (viewModel.uiState.value.phase is AnalyzerPhase.CapturingLiveEnrollment) {
            val elapsed = android.os.SystemClock.elapsedRealtime() - enrollLaunchedAtMs
            if (result.resultCode == RESULT_OK || elapsed >= 3_500L) {
                viewModel.finishCaptureAndGenerateReports(enrollmentAttempted = true)
            } else {
                viewModel.onEnrollmentIntentBounced()
            }
        }
    }

    private val legacyStorageLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) {
        viewModel.refreshStorageStatus()
    }

    private val allFilesSettingsLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) {
        viewModel.refreshStorageStatus()
    }

    private val importReferenceLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            handleImportedReferenceUri(uri)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        installCrashRecorder()
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            FodAnalyzerTheme {
                val uiState by viewModel.uiState.collectAsStateWithLifecycle()
                MainScreen(
                    uiState = uiState,
                    onStartAnalysis = viewModel::startFullAnalysis,
                    onRefreshRoot = viewModel::refreshRootStatus,
                    onRequestStoragePermission = ::requestStorageAccess,
                    onConfirmEnrollLaunch = {
                        viewModel.beginLiveEnrollmentCapture { intent ->
                            tryLaunchIntent(intent)
                        }
                    },
                    onSkipEnrollAndFinalize = {
                        viewModel.finishCaptureAndGenerateReports(enrollmentAttempted = false)
                    },
                    onReopenEnrollSettings = {
                        viewModel.reopenEnrollmentSettings { intent ->
                            tryLaunchIntent(intent)
                        }
                    },
                    onFinishCapture = {
                        viewModel.finishCaptureAndGenerateReports(enrollmentAttempted = true)
                    },
                    onImportReferenceRom = {
                        importReferenceLauncher.launch(arrayOf("application/json", "*/*"))
                    },
                    onClearReferenceRom = viewModel::clearReferenceSystemAnalysis,
                    onReset = viewModel::resetToIdle,
                )
            }
        }
    }

    override fun onResume() {
        super.onResume()
        viewModel.refreshStorageStatus()
    }

    private fun requestStorageAccess() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val appIntent = Intent(
                Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                Uri.parse("package:$packageName"),
            )
            val fallbackIntent = Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION)
            runCatching { allFilesSettingsLauncher.launch(appIntent) }
                .onFailure {
                    runCatching { allFilesSettingsLauncher.launch(fallbackIntent) }
                }
        } else {
            legacyStorageLauncher.launch(Manifest.permission.WRITE_EXTERNAL_STORAGE)
        }
    }

    private fun tryLaunchIntent(intent: Intent): Boolean {
        return try {
            if (intent.resolveActivity(packageManager) != null) {
                enrollLaunchedAtMs = android.os.SystemClock.elapsedRealtime()
                enrollLauncher.launch(intent)
                true
            } else {
                false
            }
        } catch (_: Throwable) {
            false
        }
    }

    private fun handleImportedReferenceUri(uri: Uri) {
        runCatching {
            val displayName = contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) cursor.getString(0) else null
            }
            val maxBytes = 12 * 1024 * 1024
            val text = contentResolver.openInputStream(uri)?.use { ins ->
                val out = ByteArrayOutputStream()
                val buf = ByteArray(16 * 1024)
                var total = 0
                while (total < maxBytes) {
                    val read = ins.read(buf, 0, minOf(buf.size, maxBytes - total))
                    if (read <= 0) break
                    out.write(buf, 0, read)
                    total += read
                }
                out.toByteArray().toString(Charsets.UTF_8)
            } ?: ""
            viewModel.loadReferenceSystemAnalysis(text, displayName)
        }
    }

    private fun installCrashRecorder() {
        val defaultHandler = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            runCatching {
                val trace = android.util.Log.getStackTraceString(throwable)
                File(filesDir, "last_crash.txt").writeText(trace.take(2000))
            }
            defaultHandler?.uncaughtException(thread, throwable)
        }
    }
}
