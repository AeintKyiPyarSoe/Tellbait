# ScamLens: Instant Scam & Phishing Verification

[![Python 3.12 / 3.13](https://img.shields.io/badge/Python-3.12%20%7C%203.13-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110+-green.svg)](https://fastapi.tiangolo.com/)
[![Tests](https://img.shields.io/badge/pytest-210%20tests-brightgreen.svg)]()

> **ScamLens** is a local, explainable scam-checking tool. Give it a screenshot or pasted text and it uses OCR, image analysis, link analysis and multilingual text rules to point out signs of phishing, fake login pages, brand impersonation and QR scams, with a plain-language reason for every finding. Thai and English are covered most thoroughly; Spanish, French, German, Chinese and Japanese have basic coverage.

**Version 1.3.0** ([what changed](CHANGELOG.md)). ScamLens is a decision aid, not a guarantee. A low score means *few known scam indicators were found*, never that a message is safe. See [Known Limitations](#-known-limitations).

---

## 📖 Project Documentation

The [`docs/`](docs/) folder holds the design and engineering documents:

1. [**Design Thinking Process**](docs/DesignThinking.md): user empathy research, problem definition, ideation and user testing method.
2. [**Project Charter**](docs/project_charter.md): justification, governance, milestones and risks (original plan).
3. [**Software Requirements Specification**](docs/requirements_specification.md): functional and non-functional requirements. **Section 8 describes what was actually built, its limitations, measured results and security controls.**
4. [**Acceptance Criteria & Test Matrix**](docs/acceptance_criteria.md): Given-When-Then scenarios and edge cases.
5. [**Database Architecture & Design**](docs/database_design.md): schema, data dictionary and retention rules. Section 7 lists the SQLite as-built differences.
6. [**UI & UI Requirements Specification**](docs/ui_and_ui_requirements.md): design tokens, wireframes, accessibility and responsive layouts.

Where a planning document and the code disagree, the code and SRS Section 8 are authoritative.

---

## 🏗️ Architecture & Pipeline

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

---

## ✨ Capabilities

- **Two input modes:** drag-and-drop or paste a screenshot (`Ctrl + V`), or switch to **Copied Text** to check an SMS, e-mail, chat message or link without an image (`POST /api/v1/scan/text`).
- **OCR with Thai support:** RapidOCR on ONNX Runtime with a bundled Thai+Latin model and PyThaiNLP word segmentation; a CJK+Latin model and Windows OCR are fallbacks. Small or low-contrast screenshots are upscaled / enhanced before OCR.
- **Text scam archetypes (scored once per message):** urgency and threats, credential requests, OTP / password hand-over, fake parcel problems, payment demands, fake invoices with call-back numbers, loans and tax refunds, prizes, job and investment schemes, family impersonation ("Hi Mum"), gift-card requests, police / court coercion, blackmail, remote-access app installs, account-deletion threats.
- **Link analysis (offline):** lookalike and typosquatted brand domains (`paypa1.com`, `micros0ft-support.com`, `apple.com.verify.net`), Unicode homoglyphs and Punycode, raw IP hosts, the `user@host` disguise, risky TLDs, free-hosting platforms, random-looking domains, link shorteners and truncated links. Every link finding is marked at the link's position on the screenshot. Understands two-level suffixes such as `co.th` and `co.uk`.
- **Brand verification (60 brands):** Thai banks (KBank, SCB, Krungthai, Bangkok Bank, Krungsri, GSB, TTB), couriers (Thailand Post, Flash Express, Kerry, J&T), telcos, Thai government agencies, and global brands. A brand is recognised from its written name; its claimed links are compared with its official domains.
- **Interface element detection:** OpenCV contour analysis finds input boxes and solid buttons/banners and links them to the OCR text, so a "Password" label only counts as a credential form when an input box is really there.
- **QR code checks:** decodes every QR code in the image, tells you which website it opens, and analyses the embedded link or dangerous action scheme (such as `intent://`, `sms:`, `smsto:`, `tel:`, `data:`, `javascript:`).
- **Honest about unreadable images:** when little or no text can be read, the result says "Image text unclear; results may be limited" instead of only showing a low score.
- **Interactive result:** numbered frames match the numbered finding cards; zoom with the buttons or `Ctrl` + mouse wheel, drag to move, and use the keyboard for every control.
- **Risk score 0-100** in four tiers (Low 0-25, Medium 26-50, High 51-75, Critical 76-100), with every contributing indicator, its weight and (for screenshots) its position on the image.
- **Bilingual advice (Thai / English)** tailored to the scam type, for example "never share an OTP" or "call your relative on their usual number".
- **PII masking:** card numbers, Thai national IDs and password / PIN / OTP values are masked before anything is stored or returned, including codes that stand before their label ("482913 is your code") and codes inside links.

---

## 🚀 Quickstart

**Option A: Windows program.** Download `ScamLens.exe` from the [Releases page](../../releases/latest) and double-click it. No Python is needed. It opens your browser by itself; starting takes about 15 seconds because the program unpacks itself first. Its database and temporary screenshots are created in the same folder as the program. The file is not code-signed, so Windows SmartScreen may show a warning.

**Option B: run from source**, as described below.

### 1. Requirements
- Windows 10/11 64-bit (tested platform), Python 3.12 or 3.13
- A modern browser (Chrome, Edge, Firefox)

### 2. Install dependencies
```powershell
pip install -r requirements.txt
```

### 3. Launch
```powershell
python run.py
```
This creates the SQLite database and brand catalog, generates the six demo screenshots, starts the server on `http://127.0.0.1:8000` (or the next free port) and opens your browser.

### 4. Use it
- Click a **1-Click Demo Scenario**, drop in your own screenshot, or paste text in the **Copied Text** tab.
- API documentation: `http://127.0.0.1:8000/docs` and `/redoc` (these two pages load their viewer from a CDN and need internet access).

### 5. Settings (environment variables)

| Variable | Default | Meaning |
| :--- | :--- | :--- |
| `SCAMLENS_UNSHORTEN` | `1` | Expand short links by asking the shortener service (never the destination). Set `0` for fully offline operation. |
| `SCAMLENS_SCAN_TTL_HOURS` | `24` | Hours before scan records (masked text and findings) are deleted. `0` keeps them. |
| `SCAMLENS_STORAGE_DIR` | `./storage` | Folder for temporary screenshot files. |
| `SCAMLENS_ALLOWED_HOSTS` | *(empty)* | Extra host names the server will answer to. Leave empty for local use. |
| `DATABASE_URL` | `sqlite:///sdcv.db` | SQLAlchemy database URL. |

---

## 🧪 Tests

```powershell
python -m pytest tests/ -v
```

The suite (210 tests, passing on Python 3.12 and 3.13) runs against a temporary database and storage folder and makes no network requests.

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
| `tests/test_v13_regressions.py` | Problems fixed in v1.3: masking, slow input, false alarms, QR codes, explanations, simultaneous scans, launcher |

### Measured detection quality

Text pipeline, hand-written synthetic messages ("correct" = scam rated High/Critical, legitimate rated Low):

| Corpus | v1.0 | v1.2 |
| :--- | :--- | :--- |
| Tuning corpus (34 scam + 24 legitimate) | 41 / 58 | 58 / 58 |
| Held-out corpus (25 scam + 20 legitimate), first run | not measured | 21 / 25 scams caught, 20 / 20 legitimate left Low |

All six bundled demo screenshots classify correctly (five scams Critical, one legitimate notice Low). These are small developer-written sets: they show the rules behave as intended, not how the tool performs on real-world scams.

---

### Measured speed

One Windows PC, 21 scans of the six demo screenshots and a text-heavy 1920x1080 image: median 1.4 s, 95th percentile 2.6 s, slowest 4.2 s (the first scan of the largest image). Twenty scans sent at the same moment all succeeded and finished within 12 s, because OCR runs one image at a time.

---

## ⚠️ Known Limitations

- **Rule-based, not learned.** Only wording and link patterns covered by the rules are recognised. A scam phrased in a new way can score Low.
- **Language depth varies.** Thai and English are well covered; Spanish, French, German, Chinese and Japanese have far fewer rules. Other languages are reported as unsupported.
- **Brand checks cover 60 listed brands** and recognise brands by written name only; picture-only logos are not recognised.
- **The malicious-domain list is a small built-in demonstration list** (16 entries). There is no live threat feed.
- **Link destinations are never opened**, so the content of a linked page is not inspected. A plain-looking unknown domain is not flagged by itself.
- **Japanese screenshots are read only in part.** The bundled OCR models miss much of the kana, so the result shows a notice. Links and brand names in Latin letters are still checked. Paste the text instead for a full check.
- **OCR can misread** small, stylised or low-contrast text, which can hide or distort a link.
- **Interface detection uses contour analysis** and can miss borderless or gradient-styled controls.
- **No real-world accuracy figure exists**; the accuracy targets in the planning documents are unverified.

---

## 🔒 Security & Privacy

ScamLens handles private messages, so it is built to keep them on your machine.

| Risk | Protection |
| :--- | :--- |
| Malicious content in a scanned screenshot running script in the UI | All scan output is HTML-escaped or set as plain text; a Content-Security-Policy blocks inline and third-party scripts; no third-party resources are loaded |
| Another website reading or driving the local API | No CORS headers; cross-site `POST` / `DELETE` requests are refused; only loopback `Host` names are answered (DNS-rebinding guard) |
| Abuse of short-link expansion to reach internal systems | Only known shortener hosts are contacted, over HTTPS, at an address verified to be public; redirects are read but never followed |
| Malicious uploads | Magic-byte check, 15 MB limit enforced while reading, 40-megapixel limit checked before decoding, PNG/JPEG/WEBP decoders only, server-generated file names |
| Sensitive data kept on disk | PII masked before storage; screenshots deleted after 30 minutes (checked every 5 minutes and at start-up); scan records deleted after 24 hours; `DELETE /api/v1/scan/{id}` removes a scan immediately |

**What it does not protect against**

- The database (`sdcv.db`) and the temporary screenshots are **not encrypted**. Any program running under your Windows account can read them until they are purged.
- There is **no login**. Keep the server on `127.0.0.1`. Do not expose it to a network without an authenticating HTTPS reverse proxy.
- With short-link expansion on, the shortener service (for example bit.ly) sees your IP address and that the link was looked up.
- An older `ScamLens.exe` does not contain the newest protections. Use the latest release, or rebuild it with `pyinstaller ScamLens.spec` after updating.

**Ethical principle:** the tool never states that content is safe. Scores of 25 or less display "Few Scam Indicators Detected" with a reminder to verify independently.

---

## 📁 Project Structure

```
Scam_Detection_Software_Using_Computer_Vision/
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
│   │   ├── risk_engine.py               # Weighted score, tiers, guardrails
│   │   ├── xai_generator.py             # Annotated overlay image
│   │   └── remediation_engine.py        # Scam-specific bilingual advice
│   ├── schemas/api_schemas.py           # Request / response schemas
│   └── routers/                         # scan.py, feedback.py, samples.py
├── frontend/                            # index.html, css/style.css, js/app.js, js/canvas_inspector.js
├── samples/                             # Demo screenshot generator & images
├── tests/                               # 210 automated tests
├── run.py                               # One-command launcher
├── ScamLens.spec                        # PyInstaller build definition
├── CHANGELOG.md                         # What changed in each version
└── requirements.txt                     # Dependencies (minimum versions)
```

### API summary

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
