package com.example

import android.content.Context
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.core.app.ApplicationProvider
import com.example.ui.AnalyzerPhase
import com.example.ui.AnalyzerUiState
import com.example.ui.MainScreen
import com.example.ui.RootStatusUi
import com.example.ui.theme.FodAnalyzerTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class ExampleRobolectricTest {

    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun `app name matches FOD Analyzer`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        assertEquals("FOD Analyzer", context.getString(R.string.app_name))
    }

    @Test
    fun `idle screen shows analyze button and triggers callback`() {
        var clicked = false
        composeRule.setContent {
            FodAnalyzerTheme(dynamicColor = false) {
                MainScreen(
                    uiState = AnalyzerUiState(
                        rootStatus = RootStatusUi.Granted("uid=0(root)", "/system/bin/su"),
                        isGsiSuspected = true,
                        phase = AnalyzerPhase.Idle,
                    ),
                    onStartAnalysis = { clicked = true },
                    onRefreshRoot = {},
                    onConfirmEnrollLaunch = {},
                    onSkipEnrollAndFinalize = {},
                    onFinishCapture = {},
                    onReset = {},
                )
            }
        }
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("start_analysis_button")
            .performScrollTo()
            .assertIsDisplayed()
            .performClick()
        assertTrue(clicked)
    }

    @Test
    fun `enrollment popup displays confirm and skip actions`() {
        var confirmed = false
        composeRule.setContent {
            FodAnalyzerTheme(dynamicColor = false) {
                MainScreen(
                    uiState = AnalyzerUiState(
                        rootStatus = RootStatusUi.Granted("uid=0(root)", "/system/bin/su"),
                        phase = AnalyzerPhase.AwaitingEnrollPopup,
                    ),
                    onStartAnalysis = {},
                    onRefreshRoot = {},
                    onConfirmEnrollLaunch = { confirmed = true },
                    onSkipEnrollAndFinalize = {},
                    onFinishCapture = {},
                    onReset = {},
                )
            }
        }
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("popup_enroll_confirm_button").assertIsDisplayed().performClick()
        assertTrue(confirmed)
    }
}
