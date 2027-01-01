"""
Uses the finished app on a connected phone or emulator like a person would, and takes screenshots.

  python android/tools/phone_test.py ScamLens.apk screenshots
  python android/tools/phone_test.py ScamLens.apk screenshots --open-only

Needs adb and Pillow.
"""

import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ElementTree
from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = "io.github.aeintkyipyarsoe.scamlens"
ACTIVITY = f"{PACKAGE}/.MainActivity"


def adb(*args, timeout=180):
    return subprocess.run(["adb", *args], check=True, capture_output=True, timeout=timeout).stdout


def shell(command):
    return adb("shell", command).decode("utf-8", "replace")


def install(apk):
    """The connection to an old emulator sometimes stalls before the installation begins."""
    for attempt in range(4):
        try:
            return adb("install", "-r", apk, timeout=60)
        except (subprocess.TimeoutExpired, subprocess.CalledProcessError) as error:
            print(f"Installation attempt {attempt + 1} failed: {error} {error.stderr}")
            adb("kill-server")
            adb("wait-for-device")
            time.sleep(10)
    raise SystemExit("The app could not be installed")


def nodes():
    """All texts on the screen with the middle of their position."""
    for _ in range(5):
        dump = adb("exec-out", "uiautomator dump /dev/tty || true").decode("utf-8", "replace")
        end = dump.find("</hierarchy>")
        if end > 0:
            tree = ElementTree.fromstring(dump[dump.find("<hierarchy"):end + len("</hierarchy>")])
            found = []
            for node in tree.iter("node"):
                x1, y1, x2, y2 = map(int, re.findall(r"-?\d+", node.get("bounds")))
                if x1 >= x2 or y1 >= y2:
                    continue  # covered, for example by the navigation bar: it has no place to tap
                for text in (node.get("text"), node.get("content-desc")):
                    if text:
                        found.append((text, (x1 + x2) // 2, (y1 + y2) // 2))
            # A slow emulator may say that its own home screen does not respond, and cover the app with that
            wait = next((n for n in found if n[0] == "Wait"), None)
            if not wait:
                return found
            shell(f"input tap {wait[1]} {wait[2]}")
        time.sleep(1)
    return []


def wait_for(text, seconds=120):
    limit = time.time() + seconds
    while time.time() < limit:
        for found, x, y in nodes():
            if text in found:
                return x, y
    raise SystemExit(f"'{text}' did not appear. On screen: {[n[0] for n in nodes()]}\n{log()}")


def tap(text):
    x, y = wait_for(text)
    shell(f"input tap {x} {y}")


def scroll_to(text):
    width, height = map(int, re.findall(r"(\d+)x(\d+)", shell("wm size"))[-1])
    last = None
    for _ in range(25):
        y = next((n[2] for n in nodes() if text in n[0]), None)
        # Not at the lower edge, where a tap could hit the navigation bar, unless the page ends there
        if y is not None and (y < height * 0.85 or y == last):
            return
        last = y
        shell(f"input swipe {width // 2} {height * 3 // 4} {width // 2} {height // 3} 400")
    raise SystemExit(f"'{text}' was not found by scrolling. On screen: {[n[0] for n in nodes()]}\n{log()}")


def log():
    """Why the app failed: how Android closed it (from Android 11 on) and the app's own messages."""
    return shell(f"dumpsys activity exit-info {PACKAGE} 2>/dev/null | head -60 || true") + adb("logcat", "-d", "-t", "300", "ScamLens:V", "AndroidRuntime:E", "DEBUG:V", "lowmemorykiller:V", "ActivityManager:I", "python.stderr:V", "*:S").decode("utf-8", "replace")


def check_keyboard_is_closed():
    time.sleep(2)
    if "mInputShown=true" in shell("dumpsys input_method"):
        raise SystemExit("The keyboard opened by itself")


def print_memory(when):
    status = shell(f"cat /proc/$(pidof {PACKAGE})/status || true")
    peak = re.search(r"VmHWM:\s+(\d+) kB", status)
    print(f"Most memory used {when}: {int(peak.group(1)) // 1024 if peak else '?'} MB")


def sideways_photo(source, target):
    """A 15-megapixel camera photo of a message: grainy, stored sideways, with a note on how to turn it."""
    picture = Image.open(source).convert("RGB")
    picture = picture.resize((picture.width * 5, picture.height * 5), Image.Resampling.BICUBIC)
    grain = Image.effect_noise(picture.size, 40).convert("RGB")
    picture = Image.blend(picture, grain, 0.1).transpose(Image.Transpose.ROTATE_90)
    exif = Image.Exif()
    exif[0x0112] = 6  # turn clockwise to view
    picture.save(target, quality=92, exif=exif)
    print(f"Photo: {picture.size}, {target.stat().st_size / 1e6:.1f} MB")


def main():
    apk, folder = sys.argv[1], Path(sys.argv[2])
    folder.mkdir(parents=True, exist_ok=True)

    def screenshot(name):
        time.sleep(1)
        (folder / f"{name}.png").write_bytes(adb("exec-out", "screencap -p"))

    shell("settings put global hide_error_dialogs 1")  # "Launcher isn't responding" on slow emulators
    install(apk)
    started = time.time()
    shell(f"am start -W -n {ACTIVITY}")
    wait_for("Choose a screenshot")
    print(f"Start page after {time.time() - started:.1f} s")
    screenshot("1-start")
    # Again, because Android may treat the first start after an installation differently
    shell(f"am force-stop {PACKAGE}; am start -W -n {ACTIVITY}")
    wait_for("Choose a screenshot")
    check_keyboard_is_closed()
    if "--open-only" in sys.argv:
        print("The app opens.")
        return

    # An example picture
    scroll_to("Fake PayPal alert")
    tap("Fake PayPal alert")
    started = time.time()
    wait_for("This looks like a scam")
    print(f"First picture checked after {time.time() - started:.1f} s (including the start of the engine)")
    print_memory("for a screenshot")
    screenshot("2-picture-result")
    scroll_to("What to do")
    screenshot("3-findings")
    scroll_to("Check another message")
    tap("Check another message")
    wait_for("Choose a screenshot")
    check_keyboard_is_closed()

    # Typed text
    tap("Or paste the message here")
    shell("input text 'Hello%sMum,%ssee%syou%sat%snoon'")
    shell("input keyevent KEYCODE_BACK")  # closes the keyboard
    tap("Check text")
    wait_for("Little points to a scam")
    shell("input keyevent KEYCODE_BACK")
    wait_for("Choose a screenshot")

    # Text shared by another app, with the phone in dark mode
    shell("cmd uimode night yes || true")
    shell(f"am start -n {ACTIVITY} -a android.intent.action.SEND -t text/plain "
          "--es android.intent.extra.TEXT 'Your PayPal account is limited. Confirm your password: https://paypal-check.xyz/login'")
    wait_for("This looks like a scam")
    screenshot("4-shared-text-dark")
    shell("input keyevent KEYCODE_BACK")
    wait_for("Choose a screenshot")
    shell("cmd uimode night no || true")

    # A photo shared by another app
    photo = folder / "message.jpg"
    sideways_photo(ROOT / "samples/images/sample_thai_kbank_phish.png", photo)
    adb("push", str(photo), "/sdcard/Pictures/message.jpg")
    shell("am broadcast -a android.intent.action.MEDIA_SCANNER_SCAN_FILE -d file:///sdcard/Pictures/message.jpg")
    picture = None
    for _ in range(20):
        rows = shell("content query --uri content://media/external/images/media --projection _id:_display_name")
        picture = re.search(r"_id=(\d+), _display_name=message\.jpg", rows)
        if picture:
            break
        time.sleep(1)
    if not picture:
        raise SystemExit("The test picture did not reach the gallery")
    uri = f"content://media/external/images/media/{picture.group(1)}"
    shell(f"am start -n {ACTIVITY} -a android.intent.action.SEND -t image/jpeg -d {uri} "
          f"--eu android.intent.extra.STREAM {uri} --grant-read-uri-permission")
    wait_for("This looks like a scam")
    print_memory("for a large photo")
    screenshot("5-shared-photo")

    # Turning the phone keeps the result
    shell("settings put system accelerometer_rotation 0; settings put system user_rotation 1")
    wait_for("This looks like a scam")
    screenshot("6-sideways")
    shell("settings put system user_rotation 0")
    time.sleep(5)  # a key pressed while the screen turns is lost
    wait_for("This looks like a scam")

    shell("input keyevent KEYCODE_BACK")
    wait_for("Choose a screenshot")
    errors = adb("logcat", "-d", "AndroidRuntime:E", "*:S").decode("utf-8", "replace")
    if PACKAGE in errors:
        raise SystemExit("The app crashed:\n" + errors)
    print("The app works.")


if __name__ == "__main__":
    main()
