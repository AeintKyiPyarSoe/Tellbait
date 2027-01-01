package io.github.aeintkyipyarsoe.tellbait

import android.graphics.Bitmap
import org.json.JSONArray
import org.json.JSONObject

enum class Tier { LOW, MEDIUM, HIGH, CRITICAL }

/** A position in the picture, from 0 to 1. */
data class Box(val left: Float, val top: Float, val right: Float, val bottom: Float)

data class Finding(val number: Int, val code: String, val title: String, val explanation: String, val weight: Int, val box: Box?)

data class Link(val domain: String, val address: String, val suspicious: Boolean)

data class ScanResult(
    val score: Int,
    val tier: Tier,
    val category: String,
    val summary: String,
    val languageWarning: String?,
    val findings: List<Finding>,
    val actions: List<String>,
    val links: List<Link>,
    val readText: String,
    val picture: Bitmap?,
) {
    /** A low score means little when the picture could not be read. */
    val isUnclear get() = tier == Tier.LOW && findings.any { it.code == "IND_UNCLEAR_IMAGE" }
}

sealed interface ScanOutcome {
    data class Done(val result: ScanResult) : ScanOutcome
    data class Failed(val message: String) : ScanOutcome

    companion object {
        fun from(json: String, picture: Bitmap?): ScanOutcome {
            val root = JSONObject(json)
            root.textOrNull("error")?.let { return Failed(it) }
            val risk = root.getJSONObject("risk_assessment")
            return Done(
                ScanResult(
                    score = risk.getInt("composite_risk_score"),
                    tier = Tier.valueOf(risk.getString("severity_tier")),
                    category = risk.getString("primary_category"),
                    summary = risk.getString("executive_summary"),
                    languageWarning = risk.textOrNull("language_warning"),
                    findings = risk.getJSONArray("indicators").objects().mapIndexed { index, it ->
                        Finding(
                            number = index + 1,
                            code = it.getString("indicator_code"),
                            title = it.getString("title"),
                            explanation = it.getString("layman_explanation"),
                            weight = it.getInt("weight_applied"),
                            box = it.optJSONObject("box")?.toBox(),
                        )
                    },
                    actions = risk.getJSONArray("actions").objects().map { it.getString("instruction_text") },
                    links = root.getJSONArray("detected_urls").objects().map {
                        Link(it.getString("root_domain"), it.getString("full_url"), it.textOrNull("threat_status") != "CLEAN")
                    },
                    readText = root.optJSONObject("ocr_extraction")?.textOrNull("raw_text").orEmpty(),
                    picture = picture,
                )
            )
        }
    }
}

private fun JSONArray.objects(): List<JSONObject> = (0 until length()).map(::getJSONObject)

private fun JSONObject.textOrNull(key: String): String? = if (isNull(key)) null else getString(key)

private fun JSONObject.toBox() = Box(
    getDouble("xmin").toFloat(), getDouble("ymin").toFloat(), getDouble("xmax").toFloat(), getDouble("ymax").toFloat()
)
