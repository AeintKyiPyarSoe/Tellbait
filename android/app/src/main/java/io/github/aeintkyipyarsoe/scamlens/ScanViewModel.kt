package io.github.aeintkyipyarsoe.scamlens

import android.app.Application
import android.net.Uri
import android.util.Log
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

sealed interface Screen {
    data object Home : Screen
    data object Checking : Screen
    data class Result(val result: ScanResult) : Screen
}

class ScanViewModel(private val app: Application) : AndroidViewModel(app) {
    private val engine = (app as ScamLensApp).engine
    private var scan: Job? = null

    var screen: Screen by mutableStateOf(Screen.Home)
        private set
    var error: String? by mutableStateOf(null)
        private set
    var message by mutableStateOf("")

    init {
        viewModelScope.launch { engine.warmUp() }
    }

    fun checkText(text: String) {
        message = text
        check { engine.scanText(text) }
    }

    fun checkPicture(uri: Uri) = check {
        engine.scanImage(withContext(Dispatchers.IO) { PictureLoader.load(app.contentResolver, uri) })
    }

    fun checkExample(fileName: String) = check {
        engine.scanImage(withContext(Dispatchers.IO) { app.assets.open(fileName).use { it.readBytes() } })
    }

    fun backToStart() {
        scan?.cancel()
        screen = Screen.Home
    }

    fun clearError() {
        error = null
    }

    private fun check(action: suspend () -> ScanOutcome) {
        scan?.cancel()
        error = null
        screen = Screen.Checking
        scan = viewModelScope.launch {
            val outcome = try {
                action()
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (problem: Exception) {
                Log.e("ScamLens", "The picture could not be read", problem)
                ScanOutcome.Failed("This picture could not be opened. Please try another one.")
            }
            when (outcome) {
                is ScanOutcome.Done -> screen = Screen.Result(outcome.result)
                is ScanOutcome.Failed -> {
                    error = outcome.message
                    screen = Screen.Home
                }
            }
        }
    }
}
