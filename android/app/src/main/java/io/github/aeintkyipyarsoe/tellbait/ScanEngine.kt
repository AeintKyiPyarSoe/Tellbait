package io.github.aeintkyipyarsoe.tellbait

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.util.Log
import com.chaquo.python.PyObject
import com.chaquo.python.Python
import com.chaquo.python.android.AndroidPlatform
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.withContext
import java.util.concurrent.Executors

/** Runs the Python scanning engine (../backend). One scan at a time, always on the same thread. */
class ScanEngine(private val context: Context) {
    // The default stack of a Java thread is small for Python
    private val dispatcher = Executors.newSingleThreadExecutor { task ->
        Thread(null, task, "scan-engine", 8L * 1024 * 1024)
    }.asCoroutineDispatcher()

    private var module: PyObject? = null

    /** Loads the engine ahead of the first scan. */
    suspend fun warmUp() {
        withContext(dispatcher) { runCatching { module() }.onFailure { Log.e(TAG, "Start failed", it) } }
    }

    suspend fun scanText(text: String): ScanOutcome = scan {
        ScanOutcome.from(it.callAttr("scan_text", text).toString(), null)
    }

    suspend fun scanImage(data: ByteArray): ScanOutcome = scan {
        val (json, picture) = it.callAttr("scan_image", data).asList()
        ScanOutcome.from(json.toString(), picture?.toJava(ByteArray::class.java)?.let(::decode))
    }

    private suspend fun scan(action: (PyObject) -> ScanOutcome): ScanOutcome = withContext(dispatcher) {
        try {
            action(module())
        } catch (error: Exception) {
            Log.e(TAG, "Scan failed", error)
            ScanOutcome.Failed("The check could not be completed. Please try again.")
        } catch (error: OutOfMemoryError) {
            Log.e(TAG, "Out of memory", error)
            ScanOutcome.Failed("This picture needs more memory than the phone can spare. Crop it to the message and try again.")
        }
    }

    private fun module(): PyObject = module ?: run {
        if (!Python.isStarted()) Python.start(AndroidPlatform(context))
        Python.getInstance().getModule("tellbait_android").also {
            it.callAttr("start", context.cacheDir.path)
            module = it
        }
    }

    private fun decode(png: ByteArray): Bitmap? = BitmapFactory.decodeByteArray(png, 0, png.size)

    private companion object {
        const val TAG = "Tellbait"
    }
}
