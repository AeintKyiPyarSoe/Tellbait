package io.github.aeintkyipyarsoe.tellbait

import android.content.pm.PackageManager
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** The phone must rate every message like the PC version (android/tools/expected_results.py). */
@RunWith(AndroidJUnit4::class)
class EngineTest {
    private val app = InstrumentationRegistry.getInstrumentation().targetContext.applicationContext as TellbaitApp
    private val expected = InstrumentationRegistry.getInstrumentation().context.assets
        .open("expected_results.json").use { JSONObject(it.reader().readText()) }

    @Test
    fun textsGetTheSameResultAsOnThePc() = compare("texts") { app.engine.scanText(it.getString("text")) }

    @Test
    fun picturesGetTheSameResultAsOnThePc() = compare("images") { case ->
        app.engine.scanImage(app.assets.open(case.getString("file")).use { it.readBytes() })
    }

    @Test
    fun aFileThatIsNotAPictureGivesAnExplanation() = runBlocking {
        val outcome = app.engine.scanImage("not a picture".toByteArray())
        assertTrue((outcome as ScanOutcome.Failed).message, outcome.message.contains("image format"))
    }

    @Test
    fun nothingIsLeftBehindAfterAScan() = runBlocking {
        app.engine.scanImage(app.assets.open("sample_paypal_phish.png").use { it.readBytes() })
        val kept = app.cacheDir.walk().filter { it.extension in listOf("png", "db") }.toList()
        assertEquals(emptyList<Any>(), kept)
    }

    @Test
    fun theAppCannotUseTheInternet() {
        val info = app.packageManager.getPackageInfo(app.packageName, PackageManager.GET_PERMISSIONS)
        val system = info.requestedPermissions.orEmpty().filter { it.startsWith("android.permission.") }
        assertEquals(emptyList<String>(), system)
    }

    private fun compare(group: String, scan: suspend (JSONObject) -> ScanOutcome) = runBlocking {
        val differences = mutableListOf<String>()
        expected.getJSONArray(group).forEachObject { case ->
            val started = System.currentTimeMillis()
            val outcome = scan(case)
            assertTrue("$outcome", outcome is ScanOutcome.Done)
            val result = (outcome as ScanOutcome.Done).result
            if (group == "images") assertNotNull(result.picture)
            val name = case.optString("file").ifEmpty { case.getString("text") }
            val wanted = "${case.getInt("score")} ${case.getString("tier")} ${case.getJSONArray("findings").strings()} ${case.getJSONArray("domains").strings()}"
            val actual = "${result.score} ${result.tier} ${result.findings.map { it.code }} ${result.links.map { it.domain }}"
            Log.i("EngineTest", "${System.currentTimeMillis() - started} ms $name: $actual")
            if (actual != wanted) differences += "$name\n  PC:    $wanted\n  phone: $actual"
        }
        assertTrue(differences.joinToString("\n"), differences.isEmpty())
    }

    private suspend fun JSONArray.forEachObject(action: suspend (JSONObject) -> Unit) {
        for (index in 0 until length()) action(getJSONObject(index))
    }

    private fun JSONArray.strings() = (0 until length()).map(::getString)
}
