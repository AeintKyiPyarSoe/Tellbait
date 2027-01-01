package io.github.aeintkyipyarsoe.scamlens

import android.content.ContentResolver
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.ColorSpace
import android.graphics.ImageDecoder
import android.net.Uri
import android.os.Build
import androidx.annotation.RequiresApi
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import kotlin.math.max
import kotlin.math.roundToInt

/**
 * Reads a shared or chosen picture.
 *
 * It may come from a stranger, so Android's own decoder opens it where possible. That one is updated with the
 * phone and also knows HEIC and GIF. The engine then only sees a clean PNG.
 */
object PictureLoader {
    private const val MAX_BYTES = 15 * 1024 * 1024 // the engine's limit
    private const val MAX_SIDE = 2560 // the engine shrinks larger pictures to this size itself

    fun load(resolver: ContentResolver, uri: Uri): ByteArray {
        // Another app could pass the path of one of our own private files
        if (uri.scheme != ContentResolver.SCHEME_CONTENT) throw IOException("Unsupported address")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) return png(decode(resolver, uri))

        // Before Android 9 the system decoder ignores how a photo was turned, so the engine opens what it can
        val bytes = open(resolver, uri).use { it.readUpTo(MAX_BYTES + 1) }
        return if (bytes.size <= MAX_BYTES && isSupported(bytes)) bytes else png(decodeOld(resolver, uri))
    }

    @RequiresApi(Build.VERSION_CODES.P)
    private fun decode(resolver: ContentResolver, uri: Uri): Bitmap =
        ImageDecoder.decodeBitmap(ImageDecoder.createSource(resolver, uri)) { decoder, info, _ ->
            decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
            decoder.setTargetColorSpace(ColorSpace.get(ColorSpace.Named.SRGB))
            val scale = scale(info.size.width, info.size.height)
            if (scale < 1f) {
                decoder.setTargetSize(scaled(info.size.width, scale), scaled(info.size.height, scale))
            }
        }

    private fun decodeOld(resolver: ContentResolver, uri: Uri): Bitmap {
        val options = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        open(resolver, uri).use { BitmapFactory.decodeStream(it, null, options) }
        options.inSampleSize = max(1, max(options.outWidth, options.outHeight) / MAX_SIDE)
        options.inJustDecodeBounds = false
        val picture = open(resolver, uri).use { BitmapFactory.decodeStream(it, null, options) }
            ?: throw IOException("This is not a picture")
        val scale = scale(picture.width, picture.height)
        if (scale == 1f) return picture
        return Bitmap.createScaledBitmap(picture, scaled(picture.width, scale), scaled(picture.height, scale), true)
    }

    private fun png(picture: Bitmap): ByteArray =
        ByteArrayOutputStream().also { picture.compress(Bitmap.CompressFormat.PNG, 100, it) }.toByteArray()

    private fun scale(width: Int, height: Int) = minOf(1f, MAX_SIDE.toFloat() / max(width, height))

    private fun scaled(side: Int, scale: Float) = max(1, (side * scale).roundToInt())

    private fun open(resolver: ContentResolver, uri: Uri): InputStream =
        resolver.openInputStream(uri) ?: throw IOException("The picture cannot be opened")

    private fun InputStream.readUpTo(limit: Int): ByteArray {
        val result = ByteArrayOutputStream()
        val buffer = ByteArray(64 * 1024)
        while (result.size() < limit) {
            val count = read(buffer, 0, minOf(buffer.size, limit - result.size()))
            if (count < 0) break
            result.write(buffer, 0, count)
        }
        return result.toByteArray()
    }

    private fun isSupported(data: ByteArray): Boolean {
        fun hasAt(offset: Int, vararg expected: Int) =
            data.size >= offset + expected.size && expected.indices.all { data[offset + it] == expected[it].toByte() }
        return hasAt(0, 0x89, 'P'.code, 'N'.code, 'G'.code) ||
            hasAt(0, 0xFF, 0xD8, 0xFF) ||
            (hasAt(0, 'R'.code, 'I'.code, 'F'.code, 'F'.code) && hasAt(8, 'W'.code, 'E'.code, 'B'.code, 'P'.code))
    }
}
