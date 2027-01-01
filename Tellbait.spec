# -*- mode: python ; coding: utf-8 -*-
"""
PyInstaller Specification for Tellbait.
Packages the full FastAPI backend, AI/CV perception subsystems, Multilingual ONNX OCR,
and responsive web frontend into a standalone Windows executable.
"""

import sys
from pathlib import Path
from PyInstaller.utils.hooks import collect_data_files, collect_dynamic_libs, collect_submodules

block_cipher = None

# Base directory of the repository
BASE_DIR = Path(SPECPATH)

# Collect required submodules
hidden_imports = []
hidden_imports += collect_submodules('uvicorn')
hidden_imports += collect_submodules('fastapi')
hidden_imports += collect_submodules('starlette')
hidden_imports += collect_submodules('pythainlp')
hidden_imports += collect_submodules('backend')
hidden_imports += [
    'sqlite3',
    'sqlalchemy.dialects.sqlite',
    'rapidocr_onnxruntime',
    'onnxruntime',
    'PIL',
    'PIL.Image',
    'PIL.ImageDraw',
    'PIL.ImageFont',
    'cv2',
    'qrcode',
    'requests',
    'numpy',
    # imported only by RapidOCR's dynamically loaded modules (invisible to static analysis)
    'pyclipper',
    'shapely',
    'shapely.geometry',
    'six',
    'yaml',
    'multipart',
    'python_multipart'
]

# Deduplicate hidden imports
hidden_imports = sorted(list(set(hidden_imports)))

# Collect external package data files and binaries
datas = []
datas += [
    ('frontend', 'frontend'),
    ('backend/models', 'backend/models'),
    ('LICENSE', '.'),
    ('THIRD_PARTY_NOTICES.md', '.'),
]
datas += collect_data_files('pythainlp')
# RapidOCR adds its own package folder to sys.path and loads its detector / classifier / recognizer
# with importlib.import_module('ch_ppocr_v3_det') etc. Those must therefore exist as real .py files
# on disk inside the bundle (include_py_files=True); without them the engine silently fails to load
# and the app falls back to Windows OCR, which cannot read Thai.
datas += collect_data_files('rapidocr_onnxruntime', include_py_files=True)
datas += collect_data_files('onnxruntime')

binaries = []
binaries += collect_dynamic_libs('onnxruntime')
try:
    import pyzbar
    pyzbar_dir = Path(pyzbar.__file__).parent
    for dll in pyzbar_dir.glob("*.dll"):
        binaries.append((str(dll), "."))
        binaries.append((str(dll), "pyzbar"))
except Exception:
    pass

a = Analysis(
    ['run.py'],
    pathex=[str(BASE_DIR)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hidden_imports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    # Packages that other libraries can use but Tellbait never does. They may be installed on the build
    # PC, and the thousands of small files of jedi alone made every start slower.
    excludes=[
        'matplotlib', 'scipy', 'tkinter', 'pytest', 'pip', 'setuptools', 'IPython', 'ipykernel', 'jedi',
        'parso', 'jupyter_client', 'jupyter_core', 'debugpy', 'zmq', 'pandas', 'openpyxl', 'lxml',
        'psycopg2', 'werkzeug', 'torch',
    ],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name='Tellbait',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
