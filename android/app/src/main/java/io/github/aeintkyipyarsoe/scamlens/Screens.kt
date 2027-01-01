package io.github.aeintkyipyarsoe.scamlens

import android.content.ClipboardManager
import android.graphics.BitmapFactory
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts.PickVisualMedia
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

private const val MAX_TEXT_LENGTH = 50_000

private val EXAMPLES = listOf(
    "sample_paypal_phish.png" to "Fake PayPal alert",
    "sample_netflix_sms.png" to "Fake Netflix bill",
    "sample_delivery_quish.png" to "Parcel QR code",
    "sample_thai_kbank_phish.png" to "Fake KBank alert",
    "sample_thai_post_smishing.png" to "Fake Thailand Post",
    "sample_google_clean.png" to "Real Google notice",
)

@Composable
fun ScamLensScreens(viewModel: ScanViewModel) {
    Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        Box(Modifier.safeDrawingPadding(), contentAlignment = Alignment.TopCenter) {
            when (val screen = viewModel.screen) {
                Screen.Home -> HomeScreen(viewModel)
                Screen.Checking -> CheckingScreen(viewModel::backToStart)
                is Screen.Result -> ResultScreen(screen.result, viewModel::backToStart)
            }
        }
    }
    viewModel.error?.let { message ->
        AlertDialog(
            onDismissRequest = viewModel::clearError,
            confirmButton = { TextButton(viewModel::clearError) { Text("OK") } },
            title = { Text("Nothing was checked") },
            text = { Text(message) },
        )
    }
}

/** One scrolling column, kept to a readable width on tablets. */
@Composable
fun Page(content: @Composable ColumnScope.() -> Unit) = Column(
    Modifier
        .fillMaxSize()
        .imePadding()
        .verticalScroll(rememberScrollState())
        .padding(horizontal = 20.dp, vertical = 16.dp),
    horizontalAlignment = Alignment.CenterHorizontally,
) {
    Column(Modifier.widthIn(max = 640.dp).fillMaxWidth(), Arrangement.spacedBy(16.dp), content = content)
}

@Composable
fun SectionTitle(text: String) = Text(
    text,
    Modifier.padding(top = 8.dp).semantics { heading() },
    style = MaterialTheme.typography.titleLarge,
    fontWeight = FontWeight.Bold,
)

@Composable
private fun HomeScreen(viewModel: ScanViewModel) {
    val context = LocalContext.current
    val pickPicture = rememberLauncherForActivityResult(PickVisualMedia()) { uri -> uri?.let(viewModel::checkPicture) }

    Page {
        Column {
            Text(
                "ScamLens",
                Modifier.semantics { heading() },
                style = MaterialTheme.typography.headlineLarge,
                fontWeight = FontWeight.Bold,
            )
            Text(
                "Got a strange message? Check it before you tap anything.",
                style = MaterialTheme.typography.bodyLarge,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        Button(
            onClick = { pickPicture.launch(PickVisualMediaRequest(PickVisualMedia.ImageOnly)) },
            modifier = Modifier.fillMaxWidth().heightIn(min = 56.dp),
            shape = RoundedCornerShape(12.dp),
        ) { Text("Choose a screenshot", style = MaterialTheme.typography.titleMedium) }

        OutlinedTextField(
            value = viewModel.message,
            onValueChange = { viewModel.message = it.take(MAX_TEXT_LENGTH) },
            modifier = Modifier.fillMaxWidth(),
            label = { Text("Or paste the message here") },
            minLines = 4,
            maxLines = 10,
            shape = RoundedCornerShape(12.dp),
        )
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            OutlinedButton(
                onClick = {
                    val clip = context.getSystemService(ClipboardManager::class.java).primaryClip
                    val text = clip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(context)
                    if (!text.isNullOrBlank()) viewModel.message = text.toString().take(MAX_TEXT_LENGTH)
                },
                modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                shape = RoundedCornerShape(12.dp),
            ) { Text("Paste") }
            Button(
                onClick = { viewModel.checkText(viewModel.message) },
                modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                enabled = viewModel.message.trim().length >= 3,
                shape = RoundedCornerShape(12.dp),
            ) { Text("Check text") }
        }

        Surface(color = MaterialTheme.colorScheme.secondaryContainer, shape = RoundedCornerShape(12.dp)) {
            Column(Modifier.fillMaxWidth().padding(16.dp), Arrangement.spacedBy(4.dp)) {
                Text("Faster from any app", fontWeight = FontWeight.Bold)
                Text(
                    "Tap Share on a screenshot or message, then choose ScamLens.",
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
        }

        SectionTitle("Try an example")
        Row(Modifier.horizontalScroll(rememberScrollState()), Arrangement.spacedBy(12.dp)) {
            EXAMPLES.forEach { (file, title) -> Example(file, title) { viewModel.checkExample(file) } }
        }

        Text(
            "Everything is checked on this phone. The app has no internet permission and saves nothing.",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun Example(file: String, title: String, onClick: () -> Unit) {
    val assets = LocalContext.current.assets
    val picture = remember(file) {
        val options = BitmapFactory.Options().apply { inSampleSize = 2 }
        assets.open(file).use { BitmapFactory.decodeStream(it, null, options) }?.asImageBitmap()
    }
    Column(
        Modifier.width(132.dp).clip(RoundedCornerShape(12.dp)).clickable(onClickLabel = "Check", onClick = onClick),
        Arrangement.spacedBy(8.dp),
    ) {
        if (picture != null) {
            Image(
                picture,
                contentDescription = null,
                modifier = Modifier.fillMaxWidth().height(150.dp).clip(RoundedCornerShape(12.dp))
                    .background(MaterialTheme.colorScheme.surfaceContainer),
                contentScale = ContentScale.Crop,
                alignment = Alignment.TopCenter,
            )
        }
        Text(title, Modifier.padding(bottom = 8.dp), style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
    }
}

@Composable
private fun CheckingScreen(onCancel: () -> Unit) {
    BackHandler(onBack = onCancel)
    Column(
        Modifier.fillMaxSize().padding(24.dp),
        Arrangement.Center,
        Alignment.CenterHorizontally,
    ) {
        CircularProgressIndicator(Modifier.size(56.dp))
        Spacer(Modifier.height(24.dp))
        Text("Checking the message…", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        Text(
            "The first check after opening the app takes longer.",
            Modifier.padding(top = 4.dp, bottom = 16.dp),
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        TextButton(onCancel) { Text("Cancel") }
    }
}
