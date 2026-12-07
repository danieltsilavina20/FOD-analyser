package com.example

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.runtime.getValue
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.ui.AnalyzerPhase
import com.example.ui.MainScreen
import com.example.ui.MainViewModel
import com.example.ui.theme.FodAnalyzerTheme

class MainActivity : ComponentActivity() {

    private val viewModel: MainViewModel by viewModels()

    private val enrollLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) {
        if (viewModel.uiState.value.phase is AnalyzerPhase.CapturingLiveEnrollment) {
            viewModel.finishCaptureAndGenerateReports(enrollmentAttempted = true)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            FodAnalyzerTheme {
                val uiState by viewModel.uiState.collectAsStateWithLifecycle()
                MainScreen(
                    uiState = uiState,
                    onStartAnalysis = viewModel::startFullAnalysis,
                    onRefreshRoot = viewModel::refreshRootStatus,
                    onConfirmEnrollLaunch = {
                        viewModel.beginLiveEnrollmentCapture { intent ->
                            tryLaunchIntent(intent)
                        }
                    },
                    onSkipEnrollAndFinalize = {
                        viewModel.finishCaptureAndGenerateReports(enrollmentAttempted = false)
                    },
                    onFinishCapture = {
                        viewModel.finishCaptureAndGenerateReports(enrollmentAttempted = true)
                    },
                    onReset = viewModel::resetToIdle,
                )
            }
        }
    }

    private fun tryLaunchIntent(intent: Intent): Boolean {
        return try {
            if (intent.resolveActivity(packageManager) != null) {
                enrollLauncher.launch(intent)
                true
            } else {
                false
            }
        } catch (_: Throwable) {
            false
        }
    }
}
