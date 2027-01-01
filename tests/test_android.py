"""The parts of the Android app (android/) that can be checked on a PC."""

import importlib.util
import io
import re
import subprocess
import sys
from pathlib import Path

import cv2
import numpy as np
import pytest
from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "android/app"


def test_the_android_tests_expect_the_current_results():
    """A changed rule must reach the results that the phone is compared with. Runs in its own process."""
    done = subprocess.run(
        [sys.executable, str(ROOT / "android/tools/expected_results.py"), "--check"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300
    )
    assert done.returncode == 0, done.stderr[-2000:]


@pytest.mark.parametrize("size,angle", [((400, 20), 0), ((60, 12), 3), ((900, 48), -2), ((30, 30), 0)])
def test_the_pyclipper_stand_in_grows_boxes_like_the_original(size, angle):
    original = pytest.importorskip("pyclipper")
    spec = importlib.util.spec_from_file_location("stand_in", APP / "shims/pyclipper/pyclipper.py")
    stand_in = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(stand_in)

    def grown(module):
        offset = module.PyclipperOffset()
        offset.AddPath(cv2.boxPoints(((500, 300), size, angle)), module.JT_ROUND, module.ET_CLOSEDPOLYGON)
        return cv2.boundingRect(np.array(offset.Execute(15.5)).reshape(-1, 1, 2).astype(np.int32))

    assert np.abs(np.subtract(grown(original), grown(stand_in))).max() <= 3


def _bridge():
    spec = importlib.util.spec_from_file_location("scamlens_android", APP / "src/main/python/scamlens_android.py")
    bridge = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bridge)
    return bridge


def test_a_large_sideways_photo_is_turned_and_shrunk_for_the_phone():
    """Reading a 6-megapixel picture takes 1 GB of memory, and Android closes apps that use too much."""
    photo = Image.new("RGB", (4000, 3000), "white")
    photo.paste("red", (0, 0, 2000, 3000))
    exif = Image.Exif()
    exif[0x0112] = 6  # turn clockwise to view: the left half becomes the top half
    file = io.BytesIO()
    photo.save(file, "JPEG", exif=exif)

    bridge = _bridge()
    result = Image.open(io.BytesIO(bridge._shrink(file.getvalue())))
    assert result.height > result.width
    assert 0.98 * bridge.MAX_PIXELS < result.width * result.height <= bridge.MAX_PIXELS
    assert result.getpixel((700, 100))[1] < 50 and result.getpixel((700, result.height - 100))[1] > 200


def test_screenshots_and_broken_files_reach_the_engine_unchanged():
    file = io.BytesIO()
    Image.new("RGB", (1080, 2400), "white").save(file, "PNG")
    for data in (file.getvalue(), b"not a picture", file.getvalue()[:40]):
        assert _bridge()._shrink(data) == data


def test_the_app_asks_for_no_permissions():
    manifest = (APP / "src/main/AndroidManifest.xml").read_text("utf-8")
    assert not re.search(r"<uses-permission(?![^>]*tools:node=\"remove\")", manifest)
    assert 'android:allowBackup="false"' in manifest


def test_signing_again_replaces_the_android_part_of_the_release_notes():
    spec = importlib.util.spec_from_file_location("sign_release", ROOT / "android/tools/sign_release.py")
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    notes = "### Download\nScamLens.exe"
    for turn in ("old", "new"):
        notes = tool.with_android_notes(notes, {name: f"{turn}-{name}" for name in tool.APPS})
    assert notes.startswith("### Download\nScamLens.exe\n\n### Android app")
    assert notes.count("### Android app") == 1 and "old-" not in notes
    assert all(f"new-{name}" in notes for name in ("ScamLens-phone.apk", "ScamLens.apk"))
