# Tellbait

[![Windows build status](https://github.com/AeintKyiPyarSoe/Tellbait/actions/workflows/build-windows.yml/badge.svg?branch=main)](https://github.com/AeintKyiPyarSoe/Tellbait/actions/workflows/build-windows.yml)
[![Latest release](https://img.shields.io/github/v/release/AeintKyiPyarSoe/Tellbait?label=release)](https://github.com/AeintKyiPyarSoe/Tellbait/releases/latest)
[![Project status: active](https://www.repostatus.org/badges/latest/active.svg)](https://www.repostatus.org/#active)
[![Android build status](https://github.com/AeintKyiPyarSoe/Tellbait/actions/workflows/android.yml/badge.svg?branch=main)](https://github.com/AeintKyiPyarSoe/Tellbait/actions/workflows/android.yml)
[![Last commit](https://img.shields.io/github/last-commit/AeintKyiPyarSoe/Tellbait)](https://github.com/AeintKyiPyarSoe/Tellbait/commits/main)
[![License: MIT](https://img.shields.io/github/license/AeintKyiPyarSoe/Tellbait?color=blue)](LICENSE)

[![Runs on your computer](docs/images/badges/runs-locally.svg)](#security-and-privacy)
[![Checks screenshots, text, links and QR codes](docs/images/badges/checks.svg)](#what-it-checks)
[![Languages: Thai, English and 5 with basic coverage](docs/images/badges/languages.svg)](#known-limitations)

[![Python 3.12 or 3.13](https://img.shields.io/badge/Python-3.12%20%7C%203.13-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Platform: Windows, Android and Linux](https://img.shields.io/badge/platform-Windows%20%7C%20Android%20%7C%20Linux-555)](#quickstart)
[![FastAPI](https://img.shields.io/badge/FastAPI-00796B?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![OpenCV](https://img.shields.io/badge/OpenCV-5C3EE8?logo=opencv&logoColor=white)](https://opencv.org/)
[![ONNX Runtime](https://img.shields.io/badge/ONNX%20Runtime-005CED?logo=onnx&logoColor=white)](https://onnxruntime.ai/)
[![SQLite](https://img.shields.io/badge/SQLite-003B57?logo=sqlite&logoColor=white)](https://www.sqlite.org/)

**Check a suspicious message before you trust it.** Give Tellbait a screenshot or pasted text, and it points out signs of phishing, fake login pages, brand impersonation and QR scams, with a plain-language reason for every finding.

It runs on your own computer or Android phone, needs no account, and covers Thai and English most thoroughly. Spanish, French, German, Chinese and Japanese have basic coverage.

![Tellbait result for a made-up parcel scam: a score of 100 out of 100, numbered frames on the screenshot and a reason for each finding](docs/images/scan-result.png)

*A demo scan of an invented parcel message. It is not a real DHL notice.*

> **Tellbait is a decision aid, not a guarantee.** A low score means that few known scam indicators were found. It never means that a message is safe. See [Known limitations](#known-limitations).

## Contents

- [Quickstart](#quickstart)
- [What it checks](#what-it-checks)
- [How it works](#how-it-works)
- [Known limitations](#known-limitations)
- [Security and privacy](#security-and-privacy)
- [Tests and measurements](#tests-and-measurements)
- [Project structure](#project-structure)
- [API](#api)
- [Design documents](#design-documents)
- [Contributing](#contributing)
- [License](#license)

## Quickstart

### Option A: Windows program

1. Download `Tellbait.exe` from the [Releases page](../../releases/latest).
2. Double-click it. No Python is needed, and your browser opens by itself after about 15 seconds.

The program keeps its database and temporary screenshots in its own folder. It is not code-signed, so Windows SmartScreen may show a warning. The release notes give its SHA-256 checksum, so you can check your download.

### Option B: Android app

1. On your phone, download `Tellbait-phone.apk` from the [Releases page](../../releases/latest) and open it. It needs Android 7 or newer. Only an older 32-bit phone needs the larger `Tellbait.apk`.
2. Android asks you to allow installing from your browser or file app, because Tellbait does not come from the Play Store. Allow it, then tap **Install**.
3. In any app, tap **Share** on a screenshot or message and choose **Tellbait**. You can also open Tellbait and choose a picture or paste text.

![The Tellbait app on an Android phone: the start page, the result for a made-up PayPal message with numbered frames, and a result in dark mode](docs/images/android-app.png)

The app needs no internet and asks for no permissions. Only install it from this page, and compare the SHA-256 checksum in the release notes if you got the file elsewhere.

### Option C: Run from source

You need Python 3.12 or 3.13 and a modern browser. Windows 10/11 (64-bit) is the main platform. The source version also runs on Linux, without the Windows OCR fallback. On Linux, first install the QR code library with `sudo apt install libzbar0`; without it, some QR codes are missed.

```
git clone https://github.com/AeintKyiPyarSoe/Tellbait.git
cd Tellbait
pip install -r requirements.txt
python run.py
```

This creates the local database, starts the server on `http://127.0.0.1:8000` (or the next free port) and opens your browser.

### Use it

1. Click a **demo screenshot**, drop in your own, press `Ctrl + V`, or open the **Paste Copied Text** tab.
2. Read the score and the numbered findings.
3. Follow the advice shown for that type of scam.

### Settings

All settings are optional environment variables.

| Variable | Default | Meaning |
| :--- | :--- | :--- |
| `TELLBAIT_UNSHORTEN` | `1` | Expand short links by asking the shortener service (never the destination). Set `0` for fully offline operation. |
| `TELLBAIT_SCAN_TTL_HOURS` | `24` | Hours before scan records (masked text and findings) are deleted. `0` keeps them. |
| `TELLBAIT_STORAGE_DIR` | `./storage` | Folder for temporary screenshot files. |
| `TELLBAIT_ALLOWED_HOSTS` | *(empty)* | Extra host names the server will answer to. Leave empty for local use. |
| `DATABASE_URL` | `sqlite:///sdcv.db` | SQLAlchemy database URL. |

## What it checks

- **Two input modes:** drag-and-drop or paste a screenshot (`Ctrl + V`), or switch to **Copied Text** to check an SMS, e-mail, chat message or link without an image (`POST /api/v1/scan/text`).
- **OCR with Thai support:** RapidOCR on ONNX Runtime with a bundled Thai+Latin model and PyThaiNLP word segmentation; a CJK+Latin model and Windows OCR are fallbacks. Small or low-contrast screenshots are upscaled / enhanced before OCR, and phone photos stored sideways are turned upright.
- **Text scam archetypes (scored once per message):** urgency and threats, credential requests, OTP / password hand-over, fake parcel problems, payment demands, fake invoices with call-back numbers, loans and tax refunds, prizes, job and investment schemes, family impersonation ("Hi Mum"), gift-card requests, police / court coercion, blackmail, remote-access app installs, account-deletion threats, fake cloud-storage and renewal notices, fake virus alerts.
- **E-mail sender checks:** sender addresses at domains that cannot exist (`alert-604-118275@qzkvt.bdb`), a sender that calls itself "Trusted Sender", your own name or another company's address used as the sender's name, a brand name with a stranger's address, a greeting by e-mail address, and the spam warning of your mail app. It also reports a message that is signed by nobody in particular ("© Cloud Storage") and words with disguised letters. Show the sender details in the screenshot, or paste them with the text, to use these checks.
- **Link analysis (offline):** lookalike and typosquatted brand domains (`paypa1.com`, `micros0ft-support.com`, `apple.com.verify.net`), Unicode homoglyphs and Punycode, raw IP hosts, the `user@host` disguise, risky TLDs, free-hosting platforms (including Google Sites), random-looking domains, link shorteners and truncated links. Links broken on purpose (`hxxps://example[.]xyz`) are read as well. Every link finding is marked at the link's position on the screenshot. Understands two-level suffixes such as `co.th` and `co.uk`.
- **Brand verification (60 brands):** Thai banks (KBank, SCB, Krungthai, Bangkok Bank, Krungsri, GSB, TTB), couriers (Thailand Post, Flash Express, Kerry, J&T), telcos, Thai government agencies, and global brands. A brand is recognised from its written name; its claimed links are compared with its official domains.
- **Interface element detection:** OpenCV contour analysis finds input boxes and solid buttons/banners and links them to the OCR text, so a "Password" label only counts as a credential form when an input box is really there.
- **QR code checks:** decodes every QR code in the image, tells you which website it opens, and analyses the embedded link or dangerous action scheme (such as `intent://`, `sms:`, `smsto:`, `tel:`, `data:`, `javascript:`).
- **Honest about unreadable images:** when little or no text can be read, the result says "Image text unclear; results may be limited" instead of only showing a low score.
- **Interactive result:** numbered frames match the numbered finding cards; zoom with the buttons or `Ctrl` + mouse wheel, drag to move, and use the keyboard for every control.
- **Risk score 0-100** in four tiers (Low 0-25, Medium 26-50, High 51-75, Critical 76-100), with every contributing indicator, its weight and (for screenshots) its position on the image.
- **Bilingual advice (Thai / English)** tailored to the scam type, for example "never share an OTP" or "call your relative on their usual number".
- **PII masking:** card numbers, Thai national IDs and password / PIN / OTP values are masked before anything is stored or returned, including codes that stand before their label ("482913 is your code"), codes in two halves ("123-456") and codes inside links. A link after such a label is kept, so that it can be checked.

## How it works

```
          ┌──────────────────────────┐          ┌──────────────────────────┐
          │   Screenshot Ingestion   │          │    Copied Text Mode      │
          │   (PNG / JPG / WEBP)     │          │ (SMS, Email, Chat, Links)│
          └────────────┬─────────────┘          └────────────┬─────────────┘
                       │                                     │
        ┌──────────────┴──────────────┐                      │
        ▼                             ▼                      │
┌──────────────┐              ┌──────────────┐               │
│ UI Detector  │◄─────────────│  OCR Engine  │               │
│ OpenCV shapes│  text boxes  │ RapidOCR/ONNX│               │
│ + QR decoder │              └───────┬──────┘               │
└───────┬──────┘                      │   PII masking        │
        │       ┌─────────────────────┴──────────────────────┴─────────────────────┐
        │       ▼                                                                  ▼
        │  ┌─────────────────────────┐                                ┌─────────────────────────┐
        │  │ Multilingual Text Rules │                                │   Link Analysis         │
        │  │ scam archetypes scored  │                                │ lookalike brands, IP,   │
        │  │ once per message        │                                │ homoglyphs, TLDs, hosts │
        │  └────────────┬────────────┘                                └────────────┬────────────┘
        ▼               │                                                          │
   ┌──────────────┐     │                                                          │
   │ Brand Verify │◄────┼──────────────────────────────────────────────────────────┘
   │ 60 brands    │     │
   └───────┬──────┘     │
           └──────┬─────┴───────────────────────┐
                  ▼                             ▼
     ┌─────────────────────────┐   ┌─────────────────────────┐
     │    Scam Risk Engine     │   │  Explanations & Overlay │
     │   Score 0-100, tiers    │──►│ boxes, reasons, advice  │
     └─────────────────────────┘   └─────────────────────────┘
```

Everything runs on your own computer. The detection logic is rule-based and deterministic; the only neural model is the OCR engine.

## Known limitations

- **Rule-based, not learned.** Only wording and link patterns covered by the rules are recognised. A scam phrased in a new way can score Low.
- **Language depth varies.** Thai and English are well covered; Spanish, French, German, Chinese and Japanese have far fewer rules. Other languages are reported as unsupported.
- **Brand checks cover 60 listed brands** and recognise brands by written name only; picture-only logos are not recognised.
- **The malicious-domain list is a small built-in demonstration list** (16 entries). There is no live threat feed.
- **Link destinations are never opened**, so the content of a linked page is not inspected. A plain-looking unknown domain is not flagged by itself.
- **Japanese screenshots are read only in part.** The bundled OCR models miss much of the kana, so the result shows a notice. Links and brand names in Latin letters are still checked. Paste the text instead for a full check.
- **OCR can misread** small, stylised or low-contrast text, which can hide or distort a link.
- **Interface detection uses contour analysis** and can miss borderless or gradient-styled controls.
- **No real-world accuracy figure exists**; the accuracy targets in the planning documents are unverified.
- **The Android app was tested on emulators** with Android 7, 11 and 15 and tried on one real phone (Xiaomi), not on a range of phones. It never expands short links. Checking a picture takes longer than on a PC and uses up to 900 MB of memory, so a phone with very little memory may close the app.

## Security and privacy

Tellbait handles private messages, so it is built to keep them on your machine.

| Risk | Protection |
| :--- | :--- |
| Malicious content in a scanned screenshot running script in the UI | All scan output is HTML-escaped or set as plain text; a Content-Security-Policy blocks inline and third-party scripts; no third-party resources are loaded |
| Another website reading or driving the local API | No CORS headers; cross-site `POST` / `DELETE` requests are refused; only loopback `Host` names are answered (DNS-rebinding guard) |
| Abuse of short-link expansion to reach internal systems | Only known shortener hosts are contacted, over HTTPS, at an address verified to be public; redirects are read but never followed |
| Malicious uploads | Magic-byte check, 15 MB limit enforced while reading, 40-megapixel limit checked before decoding, PNG/JPEG/WEBP decoders only, server-generated file names |
| Sensitive data kept on disk | PII masked before storage; screenshots deleted after 30 minutes (checked every 5 minutes and at start-up); scan records deleted after 24 hours; `DELETE /api/v1/scan/{id}` removes a scan immediately |

The Android app goes further: it has no internet permission, keeps the database only in memory, and deletes each picture as soon as it has been checked. From Android 9 on, shared pictures are opened by Android's own decoder before the engine sees them.

**What it does not protect against**

- On a PC, the database (`sdcv.db`) and the temporary screenshots are **not encrypted**. Any program running under your Windows account can read them until they are purged.
- There is **no login**. Keep the server on `127.0.0.1`. Do not expose it to a network without an authenticating HTTPS reverse proxy.
- With short-link expansion on, the shortener service (for example bit.ly) sees your IP address and that the link was looked up.
- An older `ScamLens.exe` (the name before 1.6.0) does not contain the newest protections. Use the latest release, or rebuild it with `pyinstaller Tellbait.spec` after updating.

- The Android app contains Python 3.10 and OpenCV 4.5.1, the newest versions with an Android build of all parts. They no longer receive fixes, which is one reason the app has no internet access.

**Ethical principle:** the tool never states that content is safe. Scores of 25 or less display "Few Scam Indicators Detected" with a reminder to verify independently.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Tests and measurements

```
python -m pytest tests/ -v
```

The suite has 374 tests. GitHub runs it on Windows (Python 3.12 and 3.13) and Linux after every code change. It uses a temporary database and storage folder and makes no network requests. One Thai OCR test needs a Windows font and is skipped on other systems.

| File | Covers |
| :--- | :--- |
| `tests/test_preprocessor.py` | Magic bytes, size bounds, dimension normalization |
| `tests/test_cv_and_ocr.py` | Luhn check, PII masking, element detection |
| `tests/test_url_and_brand.py` | Homoglyphs, URL parsing, brand mismatch |
| `tests/test_nlp_and_risk.py` | Text classification, risk engine, safety guardrail |
| `tests/test_thai_and_multilingual.py` | Thai and multilingual rules, Thai OCR, unsupported languages |
| `tests/test_text_scan.py` | Copied-text endpoint |
| `tests/test_advanced_limitations.py` | Entropy, free hosting, family / job / police scams |
| `tests/test_detection_accuracy.py` | 29 scam and 18 legitimate messages end-to-end, typosquats, false-positive guards, visual grounding |
| `tests/test_security.py` | Cross-site and host checks, upload hardening, SSRF guards, PII storage, purge |
| `tests/test_api.py` | Health, samples, scan upload, feedback |
| `tests/test_v13_regressions.py` | Problems fixed in v1.3 releases: masking, slow input, false alarms, QR codes, explanations, simultaneous scans, launcher, sideways photos, broken links, shared pages |
| `tests/test_email_scams.py` | Made-up senders, fake cloud-storage notices, and genuine messages that look similar |
| `tests/test_android.py` | Expected results for the phone are current, stand-in package, large photos, no permissions |

The Android app has its own tests. They compare the phone's results with the PC's and use the finished app on emulators. See [android/README.md](android/README.md).

### Detection quality

Text pipeline, hand-written synthetic messages ("correct" = scam rated High/Critical, legitimate rated Low):

| Corpus | v1.0 | v1.2 |
| :--- | :--- | :--- |
| Tuning corpus (34 scam + 24 legitimate) | 41 / 58 | 58 / 58 |
| Held-out corpus (25 scam + 20 legitimate), first run | not measured | 21 / 25 scams caught, 20 / 20 legitimate left Low |

All six bundled demo screenshots classify correctly (five scams Critical, one legitimate notice Low). These are small developer-written sets: they show the rules behave as intended, not how the tool performs on real-world scams.

### Speed

One Windows PC, 21 scans of the six demo screenshots and a text-heavy 1920x1080 image: median 1.4 s, 95th percentile 2.6 s, slowest 4.2 s (the first scan of the largest image). Twenty scans sent at the same moment all succeeded and finished within 12 s, because OCR runs one image at a time.

## Project structure

```
Tellbait/
├── docs/                                # Specifications & design documents
├── backend/
│   ├── main.py                          # FastAPI app, security middleware, purge scheduler
│   ├── config.py                        # Limits, weights, tiers, environment settings
│   ├── database/
│   │   ├── connection.py                # Engine, sessions, additive schema upgrades
│   │   ├── models.py                    # SQLAlchemy models
│   │   ├── seed.py                      # 60-brand catalog & demo malicious domains
│   │   └── purge_daemon.py              # Image purge, orphan sweep, record retention
│   ├── models/ocr/thai/                 # Bundled Thai+Latin OCR model (ONNX)
│   ├── services/
│   │   ├── image_preprocessor.py        # Validation, resize, OCR enhancement
│   │   ├── ocr_engine.py                # RapidOCR / WinOCR extraction, PII masking
│   │   ├── cv_detector.py               # UI shape detection grounded with OCR text
│   │   ├── qr_decoder.py                # QR localization & decoding
│   │   ├── url_analyzer.py              # Link extraction, heuristics, safe unshortening
│   │   ├── brand_aliases.py             # Brand names / aliases shared by all matchers
│   │   ├── brand_matcher.py             # Claimed brand vs official domains
│   │   ├── nlp_analyzer.py              # Multilingual scam-archetype rules
│   │   ├── sender_checks.py             # Sender details of an e-mail
│   │   ├── storage_lures.py             # Fake cloud-storage and renewal notices
│   │   ├── domain_endings.py            # Every domain ending that exists (IANA list)
│   │   ├── risk_engine.py               # Weighted score, tiers, guardrails
│   │   ├── xai_generator.py             # Annotated overlay image
│   │   └── remediation_engine.py        # Scam-specific bilingual advice
│   ├── schemas/api_schemas.py           # Request / response schemas
│   └── routers/                         # scan.py, feedback.py, samples.py
├── android/                             # Android app, runs the same backend (see android/README.md)
├── frontend/                            # index.html, css/style.css, js/app.js, js/canvas_inspector.js
├── samples/                             # Demo screenshot generator & images
├── tests/                               # 374 automated tests
├── run.py                               # One-command launcher
├── Tellbait.spec                        # PyInstaller build definition
├── CHANGELOG.md                         # What changed in each version
├── CONTRIBUTING.md                      # How to report problems and send changes
├── SECURITY.md                          # How to report a vulnerability
├── LICENSE                              # MIT License
├── THIRD_PARTY_NOTICES.md               # Licences of bundled and required software
└── requirements.txt                     # Dependencies (minimum versions)
```

## API

Interactive API pages are at `/docs` and `/redoc` while Tellbait is running. These two pages load their viewer from a CDN and need internet access.

| Method & path | Purpose |
| :--- | :--- |
| `POST /api/v1/scan` | Scan a screenshot (multipart `file`) |
| `POST /api/v1/scan/text` | Scan pasted text (`{"text": "..."}`, 3 to 50,000 characters) |
| `GET /api/v1/scan/{scan_id}` | Fetch a scan result |
| `DELETE /api/v1/scan/{scan_id}` | Delete a scan and its images now |
| `GET /api/v1/scan/{scan_id}/image?type=raw\|annotated` | Screenshot or annotated overlay (until purged) |
| `GET /api/v1/scan/history/recent?limit=10` | Recent scans (limit 1 to 50) |
| `POST /api/v1/feedback/{scan_id}` | Submit a helpfulness rating |
| `GET /api/v1/samples`, `GET /api/v1/samples/{id}/image` | Demo scenarios |
| `GET /api/v1/health` | Health check |

## Design documents

The [`docs/`](docs/) folder holds the original planning and design work. Where a planning document and the code disagree, the code and Section 8 of the requirements specification are correct.

- [Design thinking process](docs/DesignThinking.md): user problem, ideas and planned user testing
- [Project charter](docs/project_charter.md): goals, milestones and risks from the original plan
- [Requirements specification](docs/requirements_specification.md): requirements, and in Section 8 what was actually built
- [Acceptance criteria](docs/acceptance_criteria.md): test scenarios, and in Section 6 what has and has not been verified
- [Database design](docs/database_design.md): schema and retention rules, with the SQLite differences in Section 7
- [User interface specification](docs/ui_and_ui_requirements.md): design tokens, wireframes and accessibility targets

## Contributing

Missed scams, false alarms, bug reports and code are welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md), and remove personal details from any message you share. What changed in each version is in the [changelog](CHANGELOG.md).

## License

Tellbait is released under the [MIT License](LICENSE), © 2026 Aeint Kyi Pyar Soe. The bundled Thai OCR model and the libraries it uses have their own licences, listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Brand names belong to their owners and appear only so that impersonation can be recognised. Tellbait is not affiliated with any of them.
