# Acceptance Criteria & Test Verification Matrix
## ScamLens: Multimodal Scam & Phishing Detection Platform

**Document Version:** 1.2  
**Status:** Baseline; see Section 6 for what has been verified  
**Date:** December 2026  
**Standard:** BDD / Gherkin Format (Given-When-Then) & IEEE 829 Software Test Documentation  

---

## 1. Overview & Verification Framework

This document defines the formal **Acceptance Criteria (AC)** and Quality Gates required to validate **ScamLens**. Each criterion establishes explicit preconditions, operational triggers, expected behaviors, and measurable thresholds. A capability is deemed accepted only when all associated test scenarios pass successfully across continuous integration (CI) test suites, manual verification, and human usability testing.

---

## 2. Feature Acceptance Criteria

### 2.1 Image Ingestion & Preprocessing (AC-IMG)

#### AC-IMG-01: Valid Format & Dimension Handling
- **Scenario:** User uploads a supported standard screenshot format.
- **Given** the user accesses the ScamLens application upload interface,
- **When** the user uploads an image file in PNG, JPEG, or WEBP format within 15 MB and up to $3840 \times 2160$ px,
- **Then** the system MUST successfully accept the upload,
- **And** sanitize the image magic bytes,
- **And** scale dimensions to a maximum of 2560px on the longest edge while preserving aspect ratio,
- **And** initiate the parallel perception pipeline within $\le 200$ ms.

#### AC-IMG-02: Payload Rejection & Error Guidance
- **Scenario:** User attempts to upload an unsupported format or oversized file.
- **Given** the upload interface is active,
- **When** the user attempts to upload a file exceeding 15 MB OR a file with non-image MIME type (e.g., `.pdf`, `.exe`),
- **Then** the system MUST reject the file with an HTTP 413 or 415 response code,
- **And** the UI MUST display a clear, non-technical notification: *"Please upload an image file (PNG, JPG, or WEBP) under 15MB."*
- **And** no server crash or dangling temporary file shall occur.

#### AC-IMG-03: Low-Contrast Image Enhancement
- **Scenario:** Screenshot has poor dynamic range or dark mode low contrast.
- **Given** an image is uploaded with average contrast below standard readability threshold,
- **When** the preprocessor performs luminance analysis,
- **Then** the system SHALL apply adaptive histogram equalization (CLAHE),
- **And** forward the enhanced copy to the OCR pipeline while retaining the original for visual display.

#### AC-IMG-04: Sideways Phone Photos
- **Scenario:** A phone stores the photo sideways and adds an EXIF note on how to turn it.
- **Given** a JPEG photo with an EXIF orientation other than normal,
- **When** the preprocessor loads the image,
- **Then** the system SHALL turn the picture upright before OCR, QR and layout analysis,
- **And** finding positions SHALL match the upright picture shown to the user,
- **And** an unreadable EXIF block SHALL NOT cause the scan to fail.

---

### 2.1b Copied Text Ingestion & Analysis (AC-TXT)

#### AC-TXT-01: Direct Text Phishing Verification
- **Scenario:** User pastes suspicious copied SMS, chat, or email text directly into ScamLens.
- **Given** the user toggles to the "📝 Paste Copied Text" tab or pastes plain text,
- **When** the user provides text between 3 and 50,000 characters and clicks "🔍 Analyze Copied Text",
- **Then** the system MUST invoke `POST /api/v1/scan/text`,
- **And** extract all full/partial URLs, domain components, and brand mentions without requiring an image,
- **And** evaluate urgency, credential, extortion, fake loan, and parcel smishing patterns,
- **And** return a complete `ScanResponseSchema` with `status_code 201`, `raw_image_url: null`, and calibrated risk score.

#### AC-TXT-02: Real-time Clipboard Integration & PII Sanitization
- **Scenario:** User clicks "📋 Paste from Clipboard" or types text containing sensitive information.
- **Given** the clipboard contains plain text with credit card numbers (e.g., `4532-0151-1283-0366`) or passwords,
- **When** the text is submitted to the API,
- **Then** the system MUST scrub Luhn-valid card numbers to `****-****-****-XXXX` and mask passwords to `********` before persistence,
- **And** the live character counter in the UI MUST reflect the exact character count dynamically.

#### AC-TXT-03: Line-by-Line Threat Attribution in Results Dashboard
- **Scenario:** Viewing analysis results for a scanned text payload.
- **Given** a text scan response containing `sentence_classifications`,
- **When** the user is redirected to the Results Dashboard,
- **Then** the Visual Inspector stage SHALL automatically switch to the `#textInspectorView`,
- **And** render each sentence with colored threat border (`threat-critical`, `threat-high`, `threat-medium`, `threat-low`),
- **And** display category badges (e.g., `⚠️ URGENCY`, `⚠️ CREDENTIALS`, `🟢 Neutral`) and risk point increments.

---

### 2.2 Computer Vision & Object Detection (AC-CV)

#### AC-CV-01: Interface Element Detection
- **Scenario:** Screenshot contains login form elements, password inputs, and action buttons.
- **Given** a screenshot depicting a web login form or authentication prompt,
- **When** the CV object detector executes inference,
- **Then** the detector MUST identify `password_field` and `payment_button` with confidence $\ge 0.45$ (reported at 0.90 when the input box or button shape is confirmed in the pixels, 0.60 when inferred from text alone; `login_form` is not a separate class),
- **And** return normalized coordinates $(x_{min}, y_{min}, x_{max}, y_{max})$ for each detected bounding box.

#### AC-CV-02: Brand Logo Identification
- **Scenario:** Screenshot contains a recognizable corporate brand logo.
- **Given** a screenshot displaying a known brand logo (e.g., PayPal, Microsoft, Netflix, Chase, Google),
- **When** the object detector executes,
- **Then** the system MUST detect the logo bounding box and classify the brand entity with $\ge 90\%$ confidence,
- **And** pass the brand identity token to the Brand Impersonation Subsystem.

#### AC-CV-03: Low Confidence Filtering
- **Scenario:** Visual noise or partial shapes resemble interface elements.
- **Given** candidate detections with confidence scores $< 0.45$,
- **When** the detection post-processor filters raw model outputs,
- **Then** all detections below $0.45$ confidence MUST be excluded from the final detection schema to eliminate false positive visual clutter.

---

### 2.3 Optical Character Recognition (AC-OCR)

#### AC-OCR-01: High-Accuracy Text Extraction
- **Scenario:** Screenshot contains textual notifications and sender headers.
- **Given** an uploaded screenshot containing clean typography at $\ge 12$ pt equivalent,
- **When** the OCR engine runs,
- **Then** the Word Error Rate (WER) SHALL be $\le 5.0\%$,
- **And** the engine MUST output word and line tokens with pixel coordinates,
- **And** execution time SHALL NOT exceed 1200 ms for $1920 \times 1080$ px images.

#### AC-OCR-02: PII Scrubbing in Extracted Text
- **Scenario:** Screenshot accidentally contains sensitive credit card numbers or passwords.
- **Given** extracted text tokens containing a valid 16-digit credit card pattern (Luhn verified) or CV password box coordinates,
- **When** the OCR engine structures the text output for downstream logging and storage,
- **Then** the credit card digits MUST be masked (e.g., `****-****-****-1234`),
- **And** password field contents MUST NOT be retained in plaintext in scan records,
- **And** a one-time code written in two halves (e.g., `123-456`) MUST be masked completely,
- **And** a link that follows a password label MUST stay available to the URL analysis, with any secret inside it masked.

---

### 2.4 QR Code Detection & Link Decoding (AC-QR)

#### AC-QR-01: Matrix Barcode Extraction
- **Scenario:** Screenshot contains a printed or embedded QR code (Quishing).
- **Given** a screenshot with a QR code with dimension $\ge 64 \times 64$ pixels,
- **When** the QR detection and decoding pipeline executes,
- **Then** the system MUST successfully localize the QR code coordinates,
- **And** decode the embedded payload string with $100\%$ byte fidelity,
- **And** highlight the QR code with an overlay bounding box labeled `"QR Code Detected"`.

#### AC-QR-02: Malicious QR Action Classification
- **Scenario:** QR code contains an executable or phishing URL.
- **Given** a decoded QR payload containing an external URL (e.g., `https://secure-bank-login.xyz`),
- **When** the QR subsystem completes decoding,
- **Then** the URL MUST be forwarded directly to the URL Analysis and Risk Engine,
- **And** the UI explanation MUST state: *"This QR code directs your phone to an external website: [domain]."*

---

### 2.5 URL Heuristics & Threat Intelligence (AC-URL)

#### AC-URL-01: Extraction from Text Spans
- **Scenario:** Email or SMS screenshot contains inline links or unlinked plain text URLs.
- **Given** OCR extracted text containing URLs or domain patterns (e.g., `paypal-update.xyz`),
- **When** the URL extractor parses the token stream,
- **Then** all valid FQDNs and URLs MUST be isolated, normalized, and extracted for inspection,
- **And** links broken on purpose (e.g., `hxxps://example[.]xyz`) MUST be read as the link they stand for.

#### AC-URL-02: Homoglyph & Deceptive Subdomain Detection
- **Scenario:** Attackers disguise a domain using Cyrillic characters or nested subdomains.
- **Given** a URL such as `https://paypal.com.account-verification.xyz` or `https://раypаl.com` (Punycode `xn--ypl-7cd...`),
- **When** the heuristic analyzer evaluates the domain,
- **Then** the system MUST identify the registered root domain as `account-verification.xyz` (NOT `paypal.com`),
- **And** flag the presence of brand keyword misuse in subdomains (+25 Risk Points),
- **And** flag Punycode/homoglyph characters as an active threat indicator (+25 Risk Points).

#### AC-URL-03: Threat Intelligence Feed Integration & Caching
- **Scenario:** URL is listed in the local threat-intelligence list (`threat_intel_cache`; live Google Safe Browsing / PhishTank / URLhaus connectors are not implemented).
- **Given** an extracted URL present in external threat blocklists,
- **When** the threat intelligence connector queries the database/API,
- **Then** the lookup MUST return a malicious flag within $\le 1500$ ms,
- **And** the result MUST be cached in memory for 3600 seconds,
- **And** the overall Scam Risk Score MUST be automatically clamped to a minimum of 85 (Critical Risk).

#### AC-URL-04: Graceful Degradation on API Timeout
- **Scenario:** External threat intelligence service is unreachable or exceeds 1500 ms.
- **Given** a network latency spike or external API failure,
- **When** the 1500 ms timeout expires,
- **Then** the query MUST terminate gracefully without blocking the pipeline,
- **And** the system MUST fall back to structural heuristics,
- **And** set the threat intelligence status to `"External database unavailable (using local heuristics)"`.

---

### 2.6 Brand Impersonation & Identity Verification (AC-BRD)

#### AC-BRD-01: Logo vs. Domain Mismatch Detection
- **Scenario:** Screenshot shows a Microsoft logo, but the detected URL points to an unrelated domain.
- **Given** the CV model detects the `Microsoft` brand logo with confidence $\ge 0.70$,
- **And** the extracted URL domain is `microsoft-verify-support.xyz` (official domain: `microsoft.com`),
- **When** the Brand Verification Subsystem cross-references the pair,
- **Then** the system MUST declare a **Brand Impersonation Violation**,
- **And** assign $+25$ risk score points,
- **And** generate an explicit explanation: *"The screenshot shows a Microsoft logo, but the website link leads to 'microsoft-verify-support.xyz', which is NOT an official Microsoft website."*

#### AC-BRD-02: Legitimate Official Domain Discount
- **Scenario:** Legitimate notification from Google with official `google.com` domain.
- **Given** the CV model detects the `Google` logo,
- **And** the extracted URL domain is strictly `google.com` or a verified subdomain (e.g., `accounts.google.com`),
- **And** no unauthorized credential harvest forms are detected,
- **When** the Brand Verifier evaluates the match,
- **Then** the system MUST apply an Authenticity Discount of $-30$ points, preventing false alarms.

#### AC-BRD-03: Pages Anyone Can Publish on an Official Domain
- **Scenario:** A scam page or form is hosted below an official Google or Microsoft address.
- **Given** a link to `sites.google.com`, or to a shared form or document (`docs.google.com`, `forms.gle`, `forms.office.com`),
- **When** the Brand Verifier and Risk Engine evaluate the link,
- **Then** the system MUST NOT treat it as an official link or apply the Authenticity Discount,
- **And** a Google Sites page MUST be scored as free hosting,
- **And** a shared form or document alone MUST NOT raise the score, but a request for a password or payment there MUST be reported.

---

### 2.7 Natural Language Processing & Social Engineering (AC-NLP)

#### AC-NLP-01: Urgency & Coercion Detection
- **Scenario:** Message threatens immediate account closure or legal arrest.
- **Given** OCR text containing phrases such as *"Your account will be suspended within 24 hours"* or *"Immediate action required"*,
- **When** the NLP intent classifier parses the text,
- **Then** the Urgency Indicator MUST trigger with a confidence score $\ge 0.75$,
- **And** contribute $+20$ points to the composite risk score ($+25$ for two or more distinct cues),
- **And** highlight the urgent text span with an amber/red bounding box.

#### AC-NLP-02: Fake Reward / Prize Scam Identification
- **Scenario:** Message advertises unsolicited lottery winnings or gifts.
- **Given** OCR text stating *"Congratulations! You have won a $1,000 Walmart Gift Card. Claim now"*,
- **When** the NLP classifier evaluates the semantics,
- **Then** the Reward Scam indicator MUST trigger with $+10$ points,
- **And** label the attack category as `"Prize / Gift Scam"`.

---

### 2.8 Scam Risk Engine & Multi-Factor Scoring (AC-RSK)

#### AC-RSK-01: Accurate Weighted Aggregation
- **Scenario:** Screenshot exhibits multiple compounding phishing indicators.
- **Given** a screenshot with:
  - Suspicious URL (+25)
  - Brand Mismatch (+25)
  - Urgency Language (+15)
  - Password Input Field (+20)
- **When** the Scam Risk Engine aggregates the findings,
- **Then** the calculated score MUST equal $\min(100, 25+25+15+20) = 85$,
- **And** classify the verdict into the **Critical Risk** tier ($76-100$).

#### AC-RSK-02: Calibrated Severity Tier Categorization
- **Scenario:** Verify tier boundaries according to system requirements.
- **Given** calculated risk score values,
- **Then** the system MUST assign the following tiers strictly:
  - Scores $0 - 25$: **Low Risk**
  - Scores $26 - 50$: **Medium Risk**
  - Scores $51 - 75$: **High Risk**
  - Scores $76 - 100$: **Critical Risk**

#### AC-RSK-03: Strict Prohibition of "Safe" Phrasing (Safety Guardrail)
- **Scenario:** Screenshot contains a legitimate newsletter or clean notification (Score $\le 25$).
- **Given** an analysis resulting in a Low Risk score ($0 - 25$),
- **When** the verdict and explanation cards are rendered,
- **Then** the UI MUST display the primary label: `"Few Scam Indicators Detected"`,
- **And** the UI MUST NOT display the words `"Safe"`, `"Completely Clean"`, `"Verified Legitimate"`, or `"100% Secure"`,
- **And** the UI MUST include the mandatory advisory: *"Always verify the sender before providing passwords or personal details."*

---

### 2.9 Explainable AI & Interactive Visual Inspector (AC-XAI)

#### AC-XAI-01: Bounding Box Coordinate Mapping
- **Scenario:** User views the analysis result screen.
- **Given** the Risk Engine has generated findings with bounding coordinates,
- **When** the user inspects the screenshot in the web client,
- **Then** colored bounding boxes MUST render exactly over the corresponding screenshot elements,
- **And** boxes MUST scale dynamically when the user zooms or resizes the viewport.

#### AC-XAI-02: Interactive Tooltip & Side Panel Synchronization
- **Scenario:** User clicks or hovers over a bounding box on the image.
- **Given** an overlay bounding box around a suspicious URL,
- **When** the user clicks or hovers over the box,
- **Then** the box border MUST highlight with an animated pulse,
- **And** the corresponding explanation card in the side panel MUST automatically scroll into view and expand, displaying the layman explanation.

---

### 2.10 Remediation Guidance Engine (AC-REC)

#### AC-REC-01: Actionable Safety Checklist
- **Scenario:** High or Critical scam risk is detected.
- **Given** a scan result with Risk Score $\ge 51$,
- **When** the user views the Recommended Actions section,
- **Then** the interface MUST present clear, prioritized action directives:
  1. *"Do NOT click any links or scan the QR code."*
  2. *"Do NOT enter passwords or financial information."*
  3. *"Visit the official website manually by typing its verified address."*
  4. *"Delete this message or mark it as junk/phishing in your client."*

#### AC-REC-02: Compromised User Contingency Guidance
- **Scenario:** The user indicates or fears they already submitted information.
- **Given** a High/Critical detection,
- **When** the user clicks the accordion item *"What if I already clicked or entered data?"*,
- **Then** the system MUST display immediate remedial actions (e.g., reset passwords from a separate clean device, enable MFA, contact bank fraud department).

---

### 2.11 Privacy, Retention & Feedback (AC-HST)

#### AC-HST-01: Ephemeral Storage Purge
- **Scenario:** Image uploaded for scanning reaches retention expiration.
- **Given** a screenshot uploaded to server storage,
- **When** 30 minutes elapse from scan completion,
- **Then** the automated server background worker MUST delete the image file and associated intermediate feature vectors from the disk,
- **And** retain only anonymized summary telemetry (UUID, timestamp, risk score, triggered rule IDs).

#### AC-HST-02: Accuracy Feedback Submission
- **Scenario:** User submits feedback regarding scan quality.
- **Given** an analysis result view,
- **When** the user clicks `"Helpful"` or `"Inaccurate"`, rates clarity and accuracy separately (1 to 5) and submits,
- **Then** the feedback MUST be recorded with the corresponding scan UUID,
- **And** display a confirmation message: *"Thank you for helping improve scam detection for everyone."*

---

## 3. Non-Functional Acceptance Criteria (AC-NFR)

| Ref ID | Category | Metric Target | Verification Method | Acceptance Condition |
| :--- | :--- | :--- | :--- | :--- |
| **AC-NFR-01** | **Performance** | End-to-end response $\le 3000$ ms ($P95$) | Automated Load Test (k6 / Locust) with 50 concurrent virtual users | $95\%$ of all completed scans finish in $< 3.0$ seconds on benchmark images ($1920 \times 1080$). |
| **AC-NFR-02** | **Detection Quality** | *Target, not yet validated on real data (see SRS Section 8.3):* F1-Score $\ge 0.92$; FNR $\le 3.5\%$ | Evaluation across 500 labeled screenshots (300 scams, 200 legitimate) | Test dataset F1 exceeds $0.92$; no more than 10 total false negatives out of 300 phishing samples. |
| **AC-NFR-03** | **Security & Privacy** | OWASP Top 10 compliance; Zero PII leakage | Automated SAST/DAST scan + Manual penetration test | Zero High/Critical security vulnerabilities; no unmasked credit card or password strings in log files. |
| **AC-NFR-04** | **Usability & Accessibility**| SUS Score $\ge 80$; WCAG 2.1 Level AA | Usability trial with 15 non-technical participants + axe-core accessibility audit | Average SUS score across test cohort $\ge 80/100$; zero WCAG 2.1 AA violations on all screens. |

---

## 4. Edge Case & Stress Testing Matrix

| Test Case ID | Edge Case Description | Expected System Behavior | Pass/Fail Criteria |
| :---: | :--- | :--- | :--- |
| **TC-EDGE-01** | Extremely high-resolution screenshot ($4K / 3840 \times 2160$) | Preprocessor resizes image to max 2560px maintaining aspect ratio without memory crash. | Pipeline completes within 3.5s with accurate coordinates. |
| **TC-EDGE-02** | Blurry or low-resolution image ($400 \times 300$) | Adaptive contrast applied. If fewer than 8 characters are readable or average OCR confidence is $< 0.60$ (and no QR code was found), system flags: *"Image text unclear; results may be limited."* | Warning banner displayed; no unhandled exceptions. |
| **TC-EDGE-03** | Multiple QR codes in a single screenshot | System localizes all QR codes, evaluates each extracted URL independently, and reports the highest risk. | Both QR codes highlighted and analyzed in risk breakdown. |
| **TC-EDGE-04** | Screenshot containing pure non-Latin characters (e.g., Thai, Japanese) | System processes visual UI elements; Thai and Chinese text is read and classified. Japanese images are read only in part and the result says so. Unsupported languages are reported while URL/Brand rules still evaluate. | System does not crash; visual and URL risks correctly computed. |
| **TC-EDGE-05** | Screenshot of an authentic complex invoice with urgent payment terms | Authenticity check matches verified vendor domain; Risk Engine applies discount; score remains within Low/Medium tier. | No False Positive "Critical" classification; explanation explains why it passed. |

---

## 5. Human Usability & Survey Evaluation Protocol

As established in the Design Thinking evaluation phase, human evaluation will be conducted using a 5-point Likert Scale and the System Usability Scale (SUS):

```mermaid
graph LR
    Cohort[15 Test Participants<br/>Elderly, Students, Non-Tech Users] --> Tasks[8 Test Screenshot Tasks<br/>4 Phishing, 2 Legitimate, 2 Edge Cases]
    Tasks --> Evaluation[Observe Behavior & Accuracy]
    Evaluation --> LikertSurvey[5-Point Likert Survey]
    Evaluation --> SUSSurvey[10-Question SUS Assessment]
    LikertSurvey & SUSSurvey --> QualityGate{SUS >= 80 &<br/>Likert Avg >= 4.0?}
    QualityGate -->|Yes| Accepted[System Accepted]
    QualityGate -->|No| Iterate[UI / Text Refinement]
```

### 5.1 Likert Usability Acceptance Thresholds

| Survey Item | Target Minimum Average Score |
| :--- | :---: |
| 1. The scam detection system was easy to use. | $\ge 4.2 / 5.0$ |
| 2. The scam risk result was easy to understand. | $\ge 4.3 / 5.0$ |
| 3. The system clearly explained why the screenshot was suspicious. | $\ge 4.0 / 5.0$ |
| 4. Highlighting suspicious elements helped me understand the scam. | $\ge 4.4 / 5.0$ |
| 5. The recommended actions were useful and easy to follow. | $\ge 4.2 / 5.0$ |
| 6. I would use this system before interacting with a suspicious message. | $\ge 4.1 / 5.0$ |
| 7. The system increased my understanding of phishing indicators. | $\ge 4.0 / 5.0$ |

---

## 6. Acceptance Status

ScamLens is a personal project, so there was no formal sign-off by separate reviewers. This table records what has been checked and what has not.

| Area | Criteria | Status (v1.3) |
| :--- | :--- | :--- |
| **Automated tests** | All test suites pass | Met: 248 tests |
| **Safety wording** | The tool never calls content safe | Met: the low-risk wording is checked by an automated test |
| **Speed** | End-to-end response $\le 3$ s ($P95$) | Met for single scans on one Windows PC (2.6 s). No 50-user load test is recorded |
| **Detection quality** | F1 $\ge 0.92$, FNR $\le 3.5\%$ on 500 labeled screenshots | Not validated: no labeled real-world dataset exists. See SRS Section 8.3 for the small synthetic measurements |
| **Usability** | SUS $\ge 80$, Likert averages in Section 5.1 | Not validated: no results from the planned study with 15 participants are recorded |
| **Accessibility** | WCAG 2.1 Level AA | Design target: no formal audit is recorded |
| **Security** | SAST / DAST scan and penetration test | No independent scan or penetration test is recorded. `tests/test_security.py` covers the main controls in SRS Section 8.4 |
