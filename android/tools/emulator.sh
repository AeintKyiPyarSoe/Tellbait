#!/usr/bin/env bash
# The tests of the "phone" job in .github/workflows/android.yml
set -euo pipefail
mkdir -p screenshots
# If a test fails, keep what the phone showed and logged
trap 'timeout 20 adb exec-out screencap -p > screenshots/failure.png; timeout 20 adb logcat -d > screenshots/failure.txt' ERR

adb install out/engine-debug.apk
adb install out/engine-test.apk
adb shell am instrument -w io.github.aeintkyipyarsoe.tellbait.test/androidx.test.runner.AndroidJUnitRunner | tee screenshots/engine-test.txt
adb logcat -d -s EngineTest:I Tellbait:V python.stderr:V AndroidRuntime:E > screenshots/engine-log.txt
grep -q "^OK (" screenshots/engine-test.txt
adb uninstall io.github.aeintkyipyarsoe.tellbait.test
adb uninstall io.github.aeintkyipyarsoe.tellbait

if [ "$1" = 30 ]; then
  # Only this emulator accepts apps for phone processors. It lacks an instruction that text recognition
  # needs, so the smaller app is installed and opened here, and its picture check needs a real phone.
  python3 android/tools/phone_test.py out/Tellbait-phone-test.apk screenshots/phone --open-only
  adb uninstall io.github.aeintkyipyarsoe.tellbait
fi
python3 android/tools/phone_test.py out/Tellbait-test.apk screenshots
