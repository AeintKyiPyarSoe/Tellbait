package io.github.aeintkyipyarsoe.tellbait

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.ViewGroup
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.core.content.IntentCompat

class MainActivity : ComponentActivity() {
    private val viewModel: ScanViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        keepKeyboardClosed()
        setContent { TellbaitTheme { TellbaitScreens(viewModel) } }
        // After a rotation the same intent is still there, but it has been handled already
        if (savedInstanceState == null) checkSharedContent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        checkSharedContent(intent)
    }

    /**
     * Before Android 9, the system puts the cursor in the first text field of a new window, which opens the
     * keyboard over half of the page. Here the window itself takes that first focus.
     */
    private fun keepKeyboardClosed() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) return
        (window.decorView as ViewGroup).apply {
            descendantFocusability = ViewGroup.FOCUS_BEFORE_DESCENDANTS
            isFocusableInTouchMode = true
        }
    }

    private fun checkSharedContent(intent: Intent) {
        // Reopened from the list of recent apps: the content was checked when it was shared
        if (intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY != 0) return
        when (intent.action) {
            Intent.ACTION_SEND -> {
                val picture = IntentCompat.getParcelableExtra(intent, Intent.EXTRA_STREAM, Uri::class.java)
                val text = intent.getCharSequenceExtra(Intent.EXTRA_TEXT)?.toString()
                if (picture != null && intent.type?.startsWith("image/") == true) {
                    viewModel.checkPicture(picture)
                } else if (!text.isNullOrBlank()) {
                    viewModel.checkText(text)
                }
            }
            Intent.ACTION_PROCESS_TEXT -> {
                val text = intent.getCharSequenceExtra(Intent.EXTRA_PROCESS_TEXT)?.toString()
                if (!text.isNullOrBlank()) viewModel.checkText(text)
            }
        }
    }
}
