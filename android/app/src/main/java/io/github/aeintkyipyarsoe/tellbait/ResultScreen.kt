package io.github.aeintkyipyarsoe.tellbait

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

// The wording follows FR-RSK-07: a low score is never called safe
private fun ScanResult.label() = when {
    isUnclear -> "Text unclear"
    tier == Tier.CRITICAL -> "Critical scam risk"
    tier == Tier.HIGH -> "High scam risk"
    tier == Tier.MEDIUM -> "Medium risk"
    else -> "Few scam indicators detected"
}

private fun ScanResult.headline() = when {
    isUnclear -> "Not enough readable text to judge"
    tier == Tier.CRITICAL -> "This looks like a scam"
    tier == Tier.HIGH -> "This has clear signs of a scam"
    tier == Tier.MEDIUM -> "Be careful with this one"
    else -> "Little points to a scam"
}

@Composable
fun ResultScreen(result: ScanResult, onBack: () -> Unit) {
    BackHandler(onBack = onBack)
    Page {
        Verdict(result)
        result.languageWarning?.let { Note(it) }

        if (result.picture != null) MarkedPicture(result)

        if (result.findings.isNotEmpty()) {
            SectionTitle("Why")
            result.findings.forEach { FindingCard(it) }
        }

        SectionTitle("What to do")
        result.actions.forEachIndexed { index, action ->
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Text("${index + 1}.", color = MaterialTheme.colorScheme.primary, fontWeight = FontWeight.Bold)
                Text(action, style = MaterialTheme.typography.bodyLarge)
            }
        }

        if (result.links.isNotEmpty()) {
            SectionTitle("Links in the message")
            result.links.forEach { LinkRow(it) }
        }
        if (result.picture != null && result.readText.isNotBlank()) ReadText(result.readText)

        Note("Tellbait can miss scams and can be wrong. If money or a password is involved, ask the company or person directly.")
        Button(
            onBack,
            Modifier.fillMaxWidth().heightIn(min = 56.dp),
            shape = RoundedCornerShape(12.dp),
        ) { Text("Check another message", style = MaterialTheme.typography.titleMedium) }
    }
}

@Composable
private fun Verdict(result: ScanResult) {
    val colors = result.tier.colors()
    Surface(color = colors.soft, shape = RoundedCornerShape(16.dp)) {
        Column(Modifier.fillMaxWidth().padding(20.dp), Arrangement.spacedBy(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                Box(
                    Modifier.size(84.dp).clearAndSetSemantics {
                        contentDescription = "Risk score ${result.score} of 100"
                    },
                    contentAlignment = Alignment.Center,
                ) {
                    CircularProgressIndicator(
                        progress = { result.score / 100f },
                        modifier = Modifier.size(84.dp),
                        color = colors.strong,
                        trackColor = colors.text.copy(alpha = 0.2f),
                        strokeWidth = 8.dp,
                        strokeCap = StrokeCap.Round,
                        gapSize = 0.dp,
                    )
                    Text("${result.score}", fontSize = 28.sp, fontWeight = FontWeight.Bold)
                }
                Column(Modifier.weight(1f)) {
                    Text(result.label(), color = colors.text, fontWeight = FontWeight.Bold)
                    Text(
                        result.headline(),
                        Modifier.semantics { heading() },
                        style = MaterialTheme.typography.headlineSmall,
                        fontWeight = FontWeight.Bold,
                    )
                }
            }
            Text(result.summary, style = MaterialTheme.typography.bodyLarge)
        }
    }
}

/** The screenshot with a numbered frame around each finding. The numbers match the cards below it. */
@Composable
private fun MarkedPicture(result: ScanResult) {
    val picture = result.picture ?: return
    val measurer = rememberTextMeasurer()
    // Several findings about the same spot, such as one link, share a frame
    val frames = remember(result) { result.findings.filter { it.box != null }.groupBy { it.box!! } }
    val colors = Tier.entries.associateWith { it.colors().strong }

    Box(Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp))) {
        Image(
            picture.asImageBitmap(),
            contentDescription = "The checked picture with ${frames.size} marked places",
            modifier = Modifier.fillMaxWidth().aspectRatio(picture.width.toFloat() / picture.height),
        )
        Canvas(Modifier.matchParentSize()) {
            val gap = 3.dp.toPx()
            val corner = CornerRadius(4.dp.toPx())
            frames.forEach { (box, findings) ->
                val color = colors.getValue(findings.maxBy { it.weight }.severity())
                val topLeft = Offset(
                    (box.left * size.width - gap).coerceAtLeast(1f), (box.top * size.height - gap).coerceAtLeast(1f)
                )
                val bottomRight = Offset(
                    (box.right * size.width + gap).coerceAtMost(size.width - 1f),
                    (box.bottom * size.height + gap).coerceAtMost(size.height - 1f),
                )
                val frame = Size(bottomRight.x - topLeft.x, bottomRight.y - topLeft.y)
                drawRoundRect(color.copy(alpha = 0.10f), topLeft, frame, corner)
                drawRoundRect(color, topLeft, frame, corner, style = Stroke(2.dp.toPx()))

                val label = measurer.measure(
                    findings.joinToString(", ") { "${it.number}" },
                    TextStyle(Color.White, 12.sp, FontWeight.Bold),
                )
                val badge = Size(label.size.width + 12.dp.toPx(), label.size.height + 2.dp.toPx())
                // Beside the frame so that it covers no text, otherwise above it, or below at the top edge
                val x = (bottomRight.x - badge.width).coerceAtLeast(0f)
                val above = topLeft.y - badge.height
                val badgeAt = when {
                    bottomRight.x + gap + badge.width <= size.width ->
                        Offset(bottomRight.x + gap, (topLeft.y + bottomRight.y - badge.height) / 2)
                    above >= 0f -> Offset(x, above)
                    else -> Offset(x, bottomRight.y)
                }
                drawRoundRect(color, badgeAt, badge, corner)
                drawText(label, topLeft = badgeAt + Offset(6.dp.toPx(), 1.dp.toPx()))
            }
        }
    }
}

@Composable
private fun FindingCard(finding: Finding) {
    val colors = finding.severity().colors()
    Surface(color = MaterialTheme.colorScheme.surfaceContainer, shape = RoundedCornerShape(12.dp), shadowElevation = 1.dp) {
        Row(Modifier.fillMaxWidth().padding(16.dp), Arrangement.spacedBy(12.dp)) {
            Surface(color = colors.strong, contentColor = Color.White, shape = CircleShape) {
                Box(Modifier.size(28.dp), contentAlignment = Alignment.Center) {
                    Text("${finding.number}", fontSize = 14.sp, fontWeight = FontWeight.Bold)
                }
            }
            Column(Modifier.weight(1f), Arrangement.spacedBy(4.dp)) {
                Text(finding.title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                Text(finding.explanation, style = MaterialTheme.typography.bodyMedium)
                if (finding.weight != 0) {
                    Text(
                        (if (finding.weight > 0) "+" else "−") + "${kotlin.math.abs(finding.weight)} points",
                        color = colors.text,
                        style = MaterialTheme.typography.labelLarge,
                    )
                }
            }
        }
    }
}

/** Shown as plain text on purpose: a suspicious link must not be one tap away. */
@Composable
private fun LinkRow(link: Link) = Column {
    Text(
        link.domain,
        color = if (link.suspicious) Tier.CRITICAL.colors().text else MaterialTheme.colorScheme.onSurface,
        style = MaterialTheme.typography.titleMedium,
        fontWeight = FontWeight.Bold,
    )
    Text(link.address, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
}

@Composable
private fun ReadText(text: String) {
    var open by remember { mutableStateOf(false) }
    Column {
        TextButton({ open = !open }) { Text(if (open) "Hide the text that was read" else "Show the text that was read") }
        if (open) SelectionContainer { Text(text, style = MaterialTheme.typography.bodyMedium) }
    }
}

@Composable
private fun Note(text: String) = Surface(
    color = MaterialTheme.colorScheme.secondaryContainer, shape = RoundedCornerShape(12.dp)
) {
    Text(text, Modifier.fillMaxWidth().padding(16.dp), style = MaterialTheme.typography.bodyMedium)
}
