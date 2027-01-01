"""
Stand-in for the onnxruntime Python package, which has no Android build.

It offers only what RapidOCR uses and passes the work to Microsoft's official ONNX Runtime library
for Android through OnnxModel.kt.
"""

import numpy as np
from java import jarray, jbyte, jclass, jlong

_OnnxModel = jclass("io.github.aeintkyipyarsoe.scamlens.OnnxModel")


class GraphOptimizationLevel:
    ORT_ENABLE_ALL = 99


class SessionOptions:
    """RapidOCR sets a few options here; OnnxModel.kt uses the same ones."""


class _Node:
    def __init__(self, name):
        self.name = name


class _ModelMeta:
    def __init__(self, custom_metadata_map):
        self.custom_metadata_map = custom_metadata_map


class InferenceSession:
    def __init__(self, path, sess_options=None, providers=None):
        self._model = _OnnxModel(str(path))

    def get_inputs(self):
        return [_Node(str(self._model.getInputName()))]

    def get_outputs(self):
        return [_Node(str(self._model.getOutputName()))]

    def get_providers(self):
        return ["CPUExecutionProvider"]

    def get_modelmeta(self):
        characters = self._model.metadata("character")
        return _ModelMeta({} if characters is None else {"character": str(characters)})

    def run(self, output_names, inputs):
        (data,) = inputs.values()
        data = np.ascontiguousarray(data, dtype="<f4")
        result = self._model.run(jarray(jbyte)(data.tobytes()), jarray(jlong)(data.shape))
        values = np.frombuffer(bytes(result.getData()), dtype="<f4")
        return [values.reshape([int(n) for n in result.getShape()])]


def get_available_providers():
    return ["CPUExecutionProvider"]


def get_device():
    return "CPU"
