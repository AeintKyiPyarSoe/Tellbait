# ScamLens for Android

The same checks as the PC version, on the phone and without internet. Share a screenshot or a message from any app to ScamLens, and it shows a score, the marked places in the picture, the reasons and what to do.

To install it, see [Quickstart](../README.md#quickstart) in the main README. It needs Android 7 or newer.

## How it is built

The app contains no second set of rules. It runs the Python code in [`../backend`](../backend) with [Chaquopy](https://chaquo.com/chaquopy/), so a changed rule reaches both versions.

| Part | Where |
| :--- | :--- |
| Screens (Jetpack Compose) | `app/src/main/java/.../Screens.kt`, `ResultScreen.kt`, `Theme.kt` |
| Receiving shared pictures and text | `MainActivity.kt`, `PictureLoader.kt` |
| Link between the app and the engine | `ScanEngine.kt`, `app/src/main/python/scamlens_android.py` |
| Text recognition | the same models, run by ONNX Runtime for Android (`OnnxModel.kt`) |
| Stand-ins for two Python packages without an Android build | `app/shims/` |

Differences from the PC version:

- **No permissions.** Without the internet permission, Android itself prevents the app from sending anything. Short links such as `bit.ly` are therefore reported but never expanded.
- **Nothing is saved.** The database exists only in memory, and the picture is deleted as soon as it has been checked.
- **Large photos are shrunk** to 3 megapixels, because text recognition would otherwise use more memory than small phones have. Screenshots of normal size are not changed.
- **Older packages.** Python 3.10 and OpenCV 4.5.1 are the newest versions with an Android build of everything the engine needs, and they no longer receive fixes. The app therefore has no network access, and from Android 9 on the phone's own decoder opens each shared picture first.

## Building

You need JDK 17 or newer, the Android SDK and Python 3.10.

```
cd android
./gradlew assembleDebug
```

GitHub also builds the app after every change ([android.yml](../.github/workflows/android.yml)), then uses it on emulators with Android 7, 11 and 15. The engine test there compares 64 messages and the 6 demo screenshots with the results of the PC version. After a rule change, update the expected results:

```
python android/tools/expected_results.py
```

Each release has two files with the same app:

| File | For | Size |
| :--- | :--- | :--- |
| `ScamLens-phone.apk` | 64-bit phones, which is almost every phone (`-Pabis=arm64-v8a`) | 72 MB |
| `ScamLens.apk` | also older 32-bit phones and emulators | 135 MB |

A Xiaomi phone refused the large file with "There was a problem parsing the package", although it is valid and installs on emulators with Android 7 to 16. The small file works there. It also has the oldest signature type (v1), so which of the two differences helped is not known. Emulators can open the small file but not run its text recognition, so **check a picture with it on a real phone before a release**.

## Releasing

The version number comes from `backend/config.py`, and the PC and Android versions are published together.

1. Push the version tag as described in `build-windows.yml`. GitHub publishes the release with `ScamLens.exe`.
2. Download the two unsigned files that GitHub built for the same commit, sign them and add them to the release:

```
python android/tools/sign_release.py v1.5.0
```

Android installs an update only when it is signed with the same key as the installed app. The key is kept on the owner's computer, outside the repository. **If it is lost, existing users must uninstall ScamLens before they can install a newer version**, so keep a backup.
