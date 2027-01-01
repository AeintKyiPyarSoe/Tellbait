package io.github.aeintkyipyarsoe.scamlens

import ai.onnxruntime.OnnxTensor
import ai.onnxruntime.OrtEnvironment
import ai.onnxruntime.OrtSession
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** One text recognition model. Used from Python: see shims/onnxruntime. */
class OnnxModel(path: String) {
    private val environment = OrtEnvironment.getEnvironment()
    private val session = environment.createSession(path, OrtSession.SessionOptions().apply {
        setOptimizationLevel(OrtSession.SessionOptions.OptLevel.ALL_OPT)
        setCPUArenaAllocator(false)
    })

    val inputName: String = session.inputNames.first()
    val outputName: String = session.outputNames.first()

    fun metadata(key: String): String? = session.metadata.customMetadata[key]

    fun run(data: ByteArray, shape: LongArray): Output {
        val values = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN).asFloatBuffer()
        OnnxTensor.createTensor(environment, values, shape).use { input ->
            session.run(mapOf(inputName to input)).use { results ->
                val output = results.get(0) as OnnxTensor
                val floats = output.floatBuffer
                val bytes = ByteBuffer.allocate(floats.remaining() * 4).order(ByteOrder.LITTLE_ENDIAN)
                bytes.asFloatBuffer().put(floats)
                return Output(bytes.array(), output.info.shape)
            }
        }
    }

    class Output(val data: ByteArray, val shape: LongArray)
}
