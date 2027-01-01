# Third-Party Notices

ScamLens itself is released under the [MIT License](LICENSE). It includes or depends on the work of others, listed here with their licences.

## Included in this repository

| Item | Source | Licence |
| :--- | :--- | :--- |
| Thai + Latin text recognition model, `backend/models/ocr/thai/rec.onnx` and `dict.txt` (unmodified) | PP-OCRv5 Thai model by the PaddlePaddle authors ([PaddleOCR](https://github.com/PaddlePaddle/PaddleOCR)), converted to ONNX and published at [monkt/paddleocr-onnx](https://huggingface.co/monkt/paddleocr-onnx) | Apache-2.0 ([text](backend/models/ocr/thai/LICENSE)) |
| List of domain endings, `backend/services/domain_endings.py` | [IANA root zone list](https://data.iana.org/TLD/tlds-alpha-by-domain.txt) | Public data |

## Installed from PyPI (`requirements.txt`)

| Package | Licence |
| :--- | :--- |
| FastAPI, SQLAlchemy, Pydantic, pytest | MIT |
| Uvicorn, HTTPX, qrcode | BSD-3-Clause |
| Pillow | MIT-CMU |
| opencv-python, RapidOCR (`rapidocr_onnxruntime`), PyThaiNLP, python-multipart | Apache-2.0 |
| ONNX Runtime | MIT |
| pyzbar | MIT (uses the ZBar library, LGPL-2.1) |
| winocr (Windows only) | MIT |

These packages bring further dependencies under their own licences. Some binary wheels contain LGPL libraries, for example GEOS inside Shapely, FFmpeg inside opencv-python, and ZBar inside the Windows build of pyzbar.

## Inside `ScamLens.exe`

The Windows program is made with PyInstaller from the packages above and contains copies of them, including the LGPL libraries. ScamLens is open source, so you can rebuild the program with your own versions of these libraries by running `pyinstaller ScamLens.spec`.

## Inside `ScamLens.apk` and `ScamLens-phone.apk`

The Android app contains Python packages from the list above, in the versions named in [`android/app/requirements.txt`](android/app/requirements.txt), and in addition:

| Item | Licence |
| :--- | :--- |
| [Chaquopy](https://github.com/chaquo/chaquopy) (runs Python on Android) | MIT |
| Python 3.10 | PSF-2.0 |
| OpenSSL and SQLite, as part of Python | Apache-2.0, public domain |
| ONNX Runtime for Android | MIT |
| Kotlin, kotlinx.coroutines, AndroidX and Jetpack Compose | Apache-2.0 |
| NumPy, Shapely | BSD-3-Clause |
| PyYAML | MIT |
| ZBar, GEOS | LGPL-2.1 |

ScamLens is open source, so you can rebuild the app with your own versions of the LGPL libraries. See [android/README.md](android/README.md).

## Names and trademarks

Brand names in the catalog, rules, tests and demo screenshots belong to their owners. They are used only to recognise impersonation. ScamLens is not affiliated with or endorsed by any of them.
