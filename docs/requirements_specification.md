# Software Requirements Specification (SRS)
## ScamLens: Multimodal Scam & Phishing Detection Platform

**Document Standard:** IEEE Std 830-1998 / ISO/IEC/IEEE 29148:2018  
**Version:** 1.3  
**Status:** Approved  
**Date:** December 2026 (revised to match the delivered implementation; see Section 8)  

---

## 1. Introduction

### 1.1 Purpose
This Software Requirements Specification (SRS) provides a comprehensive, rigorous definition of the software requirements for **ScamLens**. It specifies all functional behaviors, performance parameters, external interfaces, architectural components, and non-functional constraints required to implement, verify, and validate the platform.

### 1.2 Scope
ScamLens is an Explainable AI (XAI) security platform engineered to detect phishing, credential theft, brand impersonation, and social engineering scams in user-submitted screenshots and raw copied messages (SMS, email, chats). The system integrates multimodal Computer Vision (CV), Optical Character Recognition (OCR), Natural Language Processing (NLP), QR code decoding, and URL heuristic analysis into a centralized Scam Risk Engine. The software outputs a calibrated risk score, visual bounding box highlights over suspicious regions, line-by-line text threat attribution, plain-language risk breakdowns, and concrete remedial advice.

### 1.3 Document Conventions
- **Requirement Identifiers:** 
  - `FR-XXX-##` indicates a Functional Requirement.
  - `NFR-XXX-##` indicates a Non-Functional Requirement.
- **Priority Ratings:** 
  - `[P1 - Mandatory]`: Critical core feature required for system viability.
  - `[P2 - Desirable]`: Significant feature required for full user experience.
  - `[P3 - Optional]`: Auxiliary capability targeted for subsequent release cycles.
- **RFC 2119 Keywords:** The keywords "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", and "MAY" are interpreted as described in RFC 2119.

### 1.4 Definitions, Acronyms, and Abbreviations

| Term / Acronym | Definition |
| :--- | :--- |
| **CV** | Computer Vision; algorithmic techniques to interpret and process digital images. |
| **OCR** | Optical Character Recognition; electronic extraction of machine-encoded text from raster graphics. |
| **NLP** | Natural Language Processing; computational analysis of textual semantics, sentiment, and intent. |
| **XAI** | Explainable Artificial Intelligence; AI architectures designed to provide human-interpretable rationale for model decisions. |
| **Homoglyph Attack** | Script spoofing technique replacing characters with visually identical glyphs from other alphabets (e.g., Cyrillic 'а' for Latin 'a'). |
| **Quishing** | QR-Code Phishing; embedding malicious redirection links inside visual matrix barcodes. |
| **FPR / FNR** | False Positive Rate (legitimate marked as scam) / False Negative Rate (scam marked as legitimate). |
| **SUS** | System Usability Scale; standardized 10-item instrument for usability measurement. |
| **PII** | Personally Identifiable Information; sensitive user data including names, account numbers, and passwords. |

---

## 2. Overall Description

### 2.1 Product Perspective
SD-CV operates as a client-server web platform and modular API service. It acts as an on-demand verification layer for non-technical users confronted with ambiguous communications across email, SMS, instant messaging, web pages, and printed media.

```mermaid
graph TD
    User([End User]) -->|Uploads Screenshot| WebClient[Responsive Web Application]
    WebClient -->|HTTPS Multipart POST| API[FastAPI Gateway / Orchestrator]
    
    subgraph "Perception Pipeline"
        API --> CVModule[Computer Vision & Object Detection Engine]
        API --> OCRModule[OCR & Coordinate Extraction Engine]
        API --> QRModule[QR Code Detection & Decoder Engine]
    end
    
    subgraph "Analytical Subsystems"
        OCRModule --> NLPModule[NLP Social Engineering & Intent Analyzer]
        OCRModule & QRModule --> URLModule[URL Heuristics & Threat Intel Service]
        CVModule & URLModule --> BrandModule[Brand Impersonation & Identity Validator]
    end
    
    subgraph "Decision & Explainability Core"
        NLPModule & URLModule & BrandModule & CVModule --> RiskEngine[Scam Risk Engine]
        RiskEngine --> XAIModule[Explainable AI & Visual Overlay Generator]
        RiskEngine --> RecEngine[Actionable Safety Advisor]
    end
    
    XAIModule & RecEngine --> API
    API -->|Structured JSON & Overlays| WebClient
```

### 2.2 User Classes and Characteristics
1. **Novice / General Consumer:**
   - Possesses minimal or no cybersecurity literacy.
   - Requires zero technical terminology, instant visual feedback, and clear behavioral directives.
2. **Elderly User:**
   - Highly vulnerable to fear-based and urgent financial manipulation.
   - Demands large typography, high color contrast, simple single-action uploads, and non-alarmist explanations.
3. **Small Business Employee / Student:**
   - Moderately computer-literate, frequent recipient of delivery tracking, vendor invoices, and shared drive invites.
   - Requires fast confirmation latency (<3 seconds) and domain verification transparency.
4. **System Administrator / Academic Researcher:**
   - Manages threat feeds, evaluates false-positive logs, retrains CV models, and audits risk engine weightings.

### 2.3 Operating Environment
- **Server Platform:** A local single-user process on the user's own computer. Windows 10/11 (64-bit) is the main platform; the test suite also runs on Linux (which needs the `libzbar0` library to read all QR codes); Python 3.12 / 3.13; ONNX Runtime on CPU. No GPU, PyTorch or cloud service is required.
- **Android app (since version 1.4):** Android 7 or newer. The same engine runs inside the app on Python 3.10 with an in-memory database, without network access and without permissions.
- **Client Web Browsers:** Google Chrome $\ge 110$, Mozilla Firefox $\ge 110$, Apple Safari $\ge 16$, Microsoft Edge $\ge 110$ (desktop and mobile viewports).
- **Network Protocol:** The server listens on the loopback interface only (`http://127.0.0.1:8000`), so traffic never leaves the machine. If the application is ever exposed on a network it MUST be placed behind an HTTPS (TLS 1.2+) reverse proxy with authentication.

### 2.4 Design and Implementation Constraints
1. **Zero-PII Storage Constraint:** Extracted textual tokens matching regex patterns for credit card numbers, national identification numbers, or raw passwords MUST be masked prior to logging.
2. **Deterministic Fallbacks:** If external threat intelligence APIs (e.g., Safe Browsing) timeout, the system MUST gracefully fall back to local structural heuristic rules without blocking the user.
3. **Conservative Verdict Guardrail:** Under no circumstance shall the system present a "Completely Safe" or "Guaranteed Legitimate" verdict, strictly enforcing the label "Few Scam Indicators Detected" with continuous vigilance disclaimers.

---

## 3. System Architecture & Processing Pipeline

```mermaid
sequenceDiagram
    autonumber
    actor User as User Browser
    participant Gateway as API Gateway
    participant CV as CV Object Detector
    participant OCR as OCR Engine
    participant QR as QR Decoder
    participant NLP as NLP Engine
    participant URL as URL & Threat Engine
    participant Brand as Brand Verifier
    participant Risk as Scam Risk Engine
    participant XAI as Explainability Engine

    User->>Gateway: POST /api/v1/scan (image_file)
    Gateway->>Gateway: Validate MIME & sanitize dimensions
    
    par Parallel Perception
        Gateway->>CV: Detect UI elements & brand logos
        CV-->>Gateway: Bounding boxes (Logos, Forms, Fields)
    and
        Gateway->>OCR: Extract text tokens + coordinates
        OCR-->>Gateway: Raw tokens, line spans, bounding boxes
    and
        Gateway->>QR: Detect matrix barcodes
        QR-->>Gateway: Decoded QR content / URLs
    end

    par Parallel Analytics
        Gateway->>NLP: Analyze tokens for social engineering cues
        NLP-->>Gateway: Urgency, Fear, Reward, Credential intent scores
    and
        Gateway->>URL: Extract URLs & run heuristic + threat lookups
        URL-->>Gateway: Domain flags, entropy, reputation results
    end

    Gateway->>Brand: Correlate detected logo vs. extracted domain
    Brand-->>Gateway: Brand mismatch status & confidence

    Gateway->>Risk: Aggregate indicators & compute multi-factor score
    Risk-->>Gateway: Calibrated Risk Score (0-100) & Severity Tier

    Gateway->>XAI: Synthesize plain-language reasons & visual overlays
    XAI-->>Gateway: Annotated overlay coordinates & recommendations

    Gateway-->>User: JSON Response (Risk, Findings, Overlays, Actions)
```

---

## 4. Functional Requirements

### 4.1 Image Ingestion & Preprocessing Subsystem (IMG)

| Req ID | Requirement Statement | Priority | Validation Method |
| :--- | :--- | :---: | :--- |
| **FR-IMG-01** | The system SHALL accept screenshot uploads in PNG, JPEG, and WEBP raster image formats. | P1 | Automated Unit Test |
| **FR-IMG-02** | The system SHALL enforce an image payload size ceiling of 15 Megabytes (MB). Files exceeding this threshold MUST be rejected with HTTP 413 Payload Too Large. | P1 | Integration Test |
| **FR-IMG-03** | The system SHALL validate image magic bytes to prevent file extension spoofing attacks (e.g., executable disguised as `.png`). | P1 | Security Test |
| **FR-IMG-04** | The system SHALL normalize image dimensions to a standardized bounding constraint (maximum 2560px on longest edge) maintaining original aspect ratio, and SHALL turn photos upright according to their EXIF orientation. | P1 | Unit Test |
| **FR-IMG-05** | The system SHALL apply adaptive histogram equalization and contrast enhancement if image luminance analysis indicates low contrast, improving subsequent OCR fidelity. | P2 | Benchmark Test |

### 4.1b Copied Text Ingestion & Parsing Subsystem (TXT)

| Req ID | Requirement Statement | Priority | Validation Method |
| :--- | :--- | :---: | :--- |
| **FR-TXT-01** | The system SHALL expose a dedicated endpoint `POST /api/v1/scan/text` accepting raw text strings (minimum 3 characters, maximum 50,000 characters) without requiring an image upload. | P1 | Automated API Test |
| **FR-TXT-02** | The text ingestion pipeline SHALL scrub recognized sensitive Personally Identifiable Information (PII) including 16-digit credit card numbers (Luhn verified) and plaintext passwords before persistence. | P1 | Security Test |
| **FR-TXT-03** | The system SHALL extract all full and partial URLs, domains, and mentioned brand names directly from copied text and route them through Threat Intelligence, homoglyph detection, and brand integrity engines. | P1 | Integration Test |
| **FR-TXT-04** | The system SHALL perform multilingual sentence-level NLP parsing on copied text, returning line-by-line threat attributions, category tags, threat severity tiers, and layman explanations. | P1 | Unit & Functional Test |
| **FR-TXT-05** | The text scanning endpoint SHALL emit an identical risk assessment schema (`composite_risk_score`, `severity_tier`, `indicators`, `actions`) as screenshot scans, ensuring seamless unified dashboard visualization. | P1 | Contract Test |

### 4.2 Computer Vision & Object Detection Subsystem (CV)

| Req ID | Requirement Statement | Priority | Validation Method |
| :--- | :--- | :---: | :--- |
| **FR-CV-01** | The system SHALL identify key interface components from screenshots. *As built:* classical OpenCV contour analysis finds rectangular controls (outlined input boxes, solid filled buttons/banners) and grounds them with the OCR text inside or beside them. A trained neural detector (YOLOv8 or equivalent) remains a future enhancement. | P1 | Unit Test |
| **FR-CV-02** | The detector MUST report the following semantic classes: `brand_logo`, `password_field`, `qr_code`, `payment_button`, `warning_banner`. (`login_form`, `url_bar` and `sender_field` are not implemented.) | P1 | Unit Test |
| **FR-CV-03** | For each detected object, the model SHALL output the class label, confidence score ($0.00 - 1.00$), and bounding box normalized coordinates $(x_{min}, y_{min}, x_{max}, y_{max})$. | P1 | Schema Verification |
| **FR-CV-04** | Detections with a confidence score below a configurable threshold (default: $0.45$) SHALL be suppressed to prevent spurious visual artifacts. | P2 | Regression Test |
| **FR-CV-05** | The system SHALL recognise known brands from their **written name (wordmark)** on screen (e.g., PayPal, Microsoft, Google, KBank, SCB, Thailand Post) using word-boundary matching against the Brand Catalog. Purely pictorial logos without text are not recognised. | P1 | Unit Test |

### 4.3 Optical Character Recognition Subsystem (OCR)

| Req ID | Requirement Statement | Priority | Validation Method |
| :--- | :--- | :---: | :--- |
| **FR-OCR-01** | The system SHALL execute optical character recognition on uploaded screenshots using an engine with bounding polygon support. *As built:* RapidOCR on ONNX Runtime with a bundled Thai+Latin recognition model, the default CJK+Latin model as fallback, and Windows OCR (`winocr`) as a last resort. | P1 | Functional Test |
| **FR-OCR-02** | The OCR engine SHALL output extracted raw text along with pixel-level bounding boxes and individual word/line confidence metrics. | P1 | JSON Schema Check |
| **FR-OCR-03** | The system SHALL perform text layout reconstruction to preserve spatial relationships (headers, body text, form labels, footer notices). | P2 | Visual Inspection |
| **FR-OCR-04** | Before anything is stored or returned, the pipeline SHALL mask payment card numbers (13-19 digits, Luhn-valid), Thai national ID numbers (13 digits, checksum-valid) and values next to password / PIN / OTP / CVV labels, in English and Thai (and values next to the word for "password" in the other supported languages), whether the value stands after the label, before it, or inside a link, and whether a code is written in one piece or two halves (`123-456`). A link that follows such a label SHALL NOT be masked as a whole, because it must still be checked. Masking applies to the full text, to individual OCR tokens, and to quoted text inside explanations. | P1 | Security Audit |
| **FR-OCR-05** | OCR text extraction for a $1920 \times 1080$ image SHOULD complete within about 3 seconds on a commodity CPU (design target; measured on one PC, see Section 8.3). | P2 | Performance Test |

### 4.4 QR Code Detection & Decoder Subsystem (QR)

| Req ID | Requirement Statement | Priority | Validation Method |
| :--- | :--- | :---: | :--- |
| **FR-QR-01** | The system SHALL scan the screenshot for the presence of 2D Quick Response (QR) matrix barcodes using CV detection and OpenCV/PyZbar decoding algorithms. | P1 | Automated Test |
| **FR-QR-02** | Upon locating a QR code, the system SHALL extract the embedded raw payload (URI, text, or vCard string). | P1 | Unit Test |
| **FR-QR-03** | If the QR payload contains a URL, the system SHALL route the extracted target URL to the URL Analysis Subsystem. | P1 | Integration Test |
| **FR-QR-04** | If the QR payload encodes an executable scheme (`intent://`, `sms:`, `smsto:`, `mms:`, `tel:`, `data:`, `javascript:`, `market:` or `itms-services:`, in upper or lower case), the system SHALL flag the QR code as a dangerous action (+25 points). | P1 | Security Test |

### 4.5 URL Parsing, Heuristics & Threat Intelligence (URL)

| Req ID | Requirement Statement | Priority | Validation Method |
| :--- | :--- | :---: | :--- |
| **FR-URL-01** | The system SHALL extract full and partial URLs from text and QR payloads: links with a scheme or `www.`, bare domains on common TLDs (e.g. `bit.ly/abc`), and de-fanged links (`hxxp://`, `[.]`). Plain e-mail addresses and file names SHALL NOT be treated as links. At most 25 links are analysed per scan. | P1 | Unit Test |
| **FR-URL-02** | The system SHALL parse URLs into scheme, subdomains, registrable domain and public suffix, honouring two-level suffixes such as `co.th`, `go.th` and `co.uk` (so `www.scb.co.th` resolves to `scb.co.th`). | P1 | Functional Test |
| **FR-URL-03** | The system SHALL detect **Homoglyph and Punycode attacks** (`xn--` labels, Cyrillic/Greek lookalike letters, labels mixing ASCII with other scripts) and **lookalike / typosquatted brand domains** (brand name embedded in an unofficial domain, digit swaps such as `paypa1`, one-character typos such as `netfilx`). | P1 | Test Suite |
| **FR-URL-04** | The system SHALL evaluate structural domain risk indicators including: IP-address hosts (including decimal/hex-encoded forms), brand names in subdomains (e.g., `paypal.com.account-verify.xyz`), the `user@host` disguise, suspicious TLDs (`.xyz`, `.top`, `.tk`, `.cfd`, ...), free-hosting platforms (including Google Sites), machine-generated labels and official-sounding keyword chains (`secure-login-verify`). | P1 | Rule Engine Test |
| **FR-URL-05** | The system SHALL detect known URL shorteners (e.g., `bit.ly`, `tinyurl.com`, `t.co`) and MAY expand them by sending an HTTPS `HEAD` request **to the shortener service only** and reading its `Location` header. The destination site SHALL never be contacted; connections SHALL only be made to addresses verified as public (SSRF / DNS-rebinding guard). The feature can be disabled with `SCAMLENS_UNSHORTEN=0`. | P2 | Unit Test (mocked network) |
| **FR-URL-06** | The system SHALL check extracted domains against a threat-intelligence list. *As built:* a **local, seeded** list of known-malicious demonstration domains stored in the `threat_intel_cache` table. Live connectors to Google Safe Browsing, PhishTank or URLhaus are **not implemented**. | P1 | Integration Test |
| **FR-URL-07** | Any outbound request (currently only short-link expansion) MUST enforce a hard timeout of $1500$ ms; on timeout or error the system SHALL fall back to local heuristics without blocking the user. | P1 | Fault Injection |
| **FR-URL-08** | Threat-list entries SHALL carry an expiry timestamp and be ignored once expired. *As built:* entries live in the SQLite `threat_intel_cache` table and are renewed for 60 days at every start; no Redis or in-memory cache is used. | P2 | Unit Test |

### 4.6 Brand Impersonation & Identity Verification Subsystem (BRD)

| Req ID | Requirement Statement | Priority | Validation Method |
| :--- | :--- | :---: | :--- |
| **FR-BRD-01** | The system SHALL maintain a verified Brand Catalog containing authoritative brand identities, their known official domains and their written aliases (60 brands). The official domains in an existing database are brought up to date at every start. Logo image embeddings are not used. | P1 | Data Audit |
| **FR-BRD-02** | When a `brand_logo` is detected by the CV subsystem, the system SHALL identify the corresponding authoritative entity (e.g., Logo: "PayPal" $\rightarrow$ Authoritative Domain: `paypal.com`). | P1 | Integration Test |
| **FR-BRD-03** | The system SHALL compare all extracted URLs against the authoritative domains of every brand claimed in the content. A link to the official site of a *different* catalog brand, or to a shared form or document (`docs.google.com`, `forms.gle`, `forms.office.com`), is treated as neutral, not as impersonation. Brand selection SHALL be deterministic. | P1 | Automated Test |
| **FR-BRD-04** | If a brand is claimed (wordmark on screen, name in the text, or a link imitating it) AND an extracted link does not belong to any official catalog domain, the system MUST flag a **Brand Impersonation Violation** (+25 Risk Points). | P1 | Acceptance Test |
| **FR-BRD-05** | If a logo is present but no URL is visible, the system SHALL check if the sender email header or displayed text claims to be the brand while displaying an unverified contact handle. *As built:* the name and address of the sender are compared; the reader's own address (To line, greeting) is ignored. | P2 | Unit Test |

### 4.7 Natural Language Processing & Social Engineering Subsystem (NLP)

| Req ID | Requirement Statement | Priority | Validation Method |
| :--- | :--- | :---: | :--- |
| **FR-NLP-01** | The system SHALL analyze extracted text using multilingual rule-based pattern matchers to detect social engineering vectors. *As built:* regular-expression cue lists per scam archetype; no transformer / machine-learned classifier is used. | P1 | Regression Corpus |
| **FR-NLP-02** | The NLP subsystem SHALL score the presence of **Urgency Language** (e.g., "within 24 hours", "immediate action required", "account will be closed"). | P1 | Precision/Recall |
| **FR-NLP-03** | The NLP subsystem SHALL score the presence of **Fear & Intimidation Language** (e.g., "unauthorized transaction detected", "legal action pending", "security breach", "law enforcement"). | P1 | Precision/Recall |
| **FR-NLP-04** | The NLP subsystem SHALL score the presence of **Reward & Prize Lures** (e.g., "you have won", "claim your voucher", "lottery payout", "exclusive crypto reward"). | P1 | Precision/Recall |
| **FR-NLP-05** | The NLP subsystem SHALL score the presence of **Credential Harvesting Prompts** (e.g., "confirm password", "enter OTP", "verify bank card details", "update billing"). | P1 | Precision/Recall |
| **FR-NLP-06** | The NLP subsystem SHALL classify the message into a primary Scam Category: General / Low Risk, Account Verification Phishing, Fake Invoice / Tech Support, Delivery / Postal Phishing, Prize / Lottery, Employment / Investment, Government / Police Extortion, Family Impersonation, OTP / Code Theft, Gift Card Impersonation, Blackmail / Extortion, Remote Access / Malicious App, Payment Demand, Advance-Fee Scam, Loan / Refund Scam, Brand Impersonation, QR Code Phishing, Fake Cloud Storage / Renewal Notice, Fake E-mail Sender, or Account Deletion / Social Media Scam. A result of MEDIUM or higher SHALL NOT be labelled General / Low Risk. | P2 | Regression Corpus |
| **FR-NLP-07** | Each scam archetype SHALL be scored **once per message** (more distinct cues of the same archetype raise its weight); a bare mention of police, a courier name, a price or the word "password" SHALL NOT by itself be scored as a scam cue. | P1 | Regression Corpus |
| **FR-NLP-08** | The system SHALL check the sender details shown in an e-mail: address endings that do not exist (compared with the built-in IANA list), self-declared trust, another address or the reader's own name as the sender's name, different 'From' and 'Sent by' sites, long numbers in the address, a warning used as the sender's name, a greeting by e-mail address and the mail app's spam warning. An ending that text recognition may have misread SHALL NOT be reported. | P1 | Unit Test |
| **FR-NLP-09** | The system SHALL recognise fake cloud-storage notices from the combination of claims (files will be lost, renewal failed, storage full) with a billing request, a nameless provider or contradicting sizes. One claim alone SHALL NOT raise the result above LOW. | P1 | Regression Corpus |
| **FR-NLP-11** | The system SHALL read words whose letters are replaced by styled, invisible, Cyrillic or Greek look-alike characters, and report a word that mixes them with ordinary letters. Web addresses SHALL keep their letters for the homoglyph check. | P1 | Unit Test |
| **FR-NLP-10** | Advice against sharing a code or password SHALL NOT be scored as a request for it. | P1 | Regression Corpus |

### 4.8 Multi-Factor Scam Risk Engine (RSK)

| Req ID | Requirement Statement | Priority | Validation Method |
| :--- | :--- | :---: | :--- |
| **FR-RSK-01** | The Risk Engine SHALL calculate a composite Scam Risk Score on an integer scale from $0$ to $100$. | P1 | Algorithm Test |
| **FR-RSK-02** | The Risk Score calculation MUST implement the parameterized indicator weighting model specified below: | P1 | Calculation Audit |

$$\text{Risk Score} = \min\left(100, \sum_{i=1}^{n} w_i \cdot I_i \right)$$

*Default Baseline Weighting Schedule:*
- Known Malicious URL in Threat Intel ($I_{\text{intel}}$): $+40$
- Brand Impersonation / Domain Mismatch ($I_{\text{brand}}$): $+25$
- High-Risk URL Heuristics (homoglyph, `@` disguise, free hosting) ($I_{\text{url}}$): $+25$; lookalike / typosquatted brand domain or raw IP host: $+30$; suspicious TLD or random-looking label: $+20$; official-sounding keyword chain: $+15$. Only the single worst link is scored: its strongest trait at full weight plus its second trait at half weight.
- Malicious or Deceptive QR Code Destination ($I_{\text{qr}}$): $+25$
- Password Field or Credential Form Detection ($I_{\text{form}}$): $+20$
- Text archetypes, each counted once per message (weight for one cue / for two or more distinct cues): Urgency $20/25$; Credential request $25/35$; Parcel problem $25/35$; Payment demand $20/30$; Account-deletion threat $25/35$; Prize lure $25/40$; Loan / refund lure $30/50$; Job / investment scheme $30/55$; Remote-access app $30/50$; Gift-card request $30/55$; Family impersonation $35/60$; Blackmail $25/60$; OTP / password hand-over $55$; Fake invoice with call-back $55$; Police / court coercion directed at the reader $60$.
- Fake cloud-storage notice: $+10$ or $+20$ for one claim, $+20$ or $+35$ for two parts, $+55$ for three or more; fake virus alert: $+25/40$, only with a number, link or prompt to act on.
- Sender details: address ending that does not exist $+30$; self-declared trust $+25$; another address as the sender's name $+25$, or $+45$ when it copies a known company; a warning or the reader's own name as the sender's name $+15$; long numbers, different 'From' and 'Sent by' sites or a greeting by address $+10$ each; the mail app's spam warning $+20$.
- A general word in place of a company name $+30$; disguised letters $+25$; order details without a date $+10$.
- Advisory-only mentions (bill, police, call-back number, link prompt): $+10$ to $+15$
- Compound bonus (deadline + request + link/phone, or a sensitive request routed through an untrusted link, which includes a shared form or document): $+15$

*These weights are defined in `backend/config.py`, `nlp_analyzer.py`, `sender_checks.py` and `storage_lures.py` in `backend/services/`; the legacy flag-based weights (urgency $+15$, financial $+15$, prize $+10$) are still applied when a caller supplies only boolean NLP flags.*

| Req ID | Requirement Statement | Priority | Validation Method |
| :--- | :--- | :---: | :--- |
| **FR-RSK-03** | The system SHALL categorize the final score into standardized Severity Tiers: | P1 | Boundary Test |
| | - **Low Risk:** $0 - 25$ | | |
| | - **Medium Risk:** $26 - 50$ | | |
| | - **High Risk:** $51 - 75$ | | |
| | - **Critical Risk:** $76 - 100$ | | |
| **FR-RSK-04** | If a verified malicious entry is confirmed by Threat Intelligence feeds, the Risk Score MUST automatically clamp to a minimum of $85$ (Critical Risk), overriding lower weighted sums. | P1 | Logic Verification |
| **FR-RSK-05** | If every link belongs to an official domain of the claimed brand, no credential form is visible, no link is suspicious, and the text contains none of the archetypes that an official link cannot excuse (OTP hand-over, gift cards, family impersonation, police coercion, blackmail, remote access, fake-invoice call-back, job scheme), the engine SHALL apply an Authenticity Discount ($-30$). | P1 | Whitelist Test |
| **FR-RSK-06** | The Risk Engine SHALL output an array of all active triggers, their allocated weights, and associated evidence coordinates. | P1 | JSON Schema Check |
| **FR-RSK-07** | The system SHALL mandate safe phrasing: whenever Risk Score $\le 25$, the UI label SHALL display `"Few Scam Indicators Detected"` and MUST NOT display `"Safe"` or `"Verified Clean"`. | P1 | UI Content Audit |

### 4.9 Explainable AI & Visual Overlay Generation (XAI)

| Req ID | Requirement Statement | Priority | Validation Method |
| :--- | :--- | :---: | :--- |
| **FR-XAI-01** | The system SHALL generate a coordinated visual overlay mapping every active risk indicator to exact pixel coordinates on the uploaded screenshot. | P1 | Visual Verification |
| **FR-XAI-02** | Visual bounding boxes SHALL use semantic color codes: `Critical (#DC2626)`, `High (#EA580C)`, `Medium (#D97706)`, `Informational (#2563EB)` (identical to the UI design tokens). | P1 | Visual QA |
| **FR-XAI-03** | For each highlighted indicator, the system SHALL generate a concise, layman-friendly explanation title and a 1–2 sentence description of why it represents a threat. | P1 | Content Review |
| **FR-XAI-04** | The system SHALL generate an overall executive summary statement synthesizing all detected hazards (e.g., *"This screenshot contains a fake PayPal alert attempting to trick you into entering credentials on an unverified domain."*). | P1 | Usability Testing |
| **FR-XAI-05** | The user interface SHALL support toggling bounding box overlays on/off and hovering over boxes to inspect contextual explanation tooltips. | P2 | Frontend Test |

### 4.10 Remediation & Educational Guidance Engine (REC)

| Req ID | Requirement Statement | Priority | Validation Method |
| :--- | :--- | :---: | :--- |
| **FR-REC-01** | The system SHALL generate context-specific, step-by-step remediation advice tailored to the detected attack category and risk severity. | P1 | Rule Table Audit |
| **FR-REC-02** | For High and Critical risks, the advice MUST explicitly instruct the user: *"Do NOT click links, scan QR codes, or submit login credentials."* | P1 | Functional Test |
| **FR-REC-03** | The system SHALL provide authoritative resolution channels (e.g., *"If you are concerned about your PayPal account, open your browser and manually type paypal.com"*). | P1 | Content Audit |
| **FR-REC-04** | The system SHALL include post-incident instructions for compromised users (e.g., *"If you already entered your password, navigate to the official portal immediately from another device and reset your credentials"*). | P2 | Expert Review |

### 4.11 User History, Feedback & Telemetry Subsystem (HST)

| Req ID | Requirement Statement | Priority | Validation Method |
| :--- | :--- | :---: | :--- |
| **FR-HST-01** | The API SHALL expose recent scans (`GET /api/v1/scan/history/recent`, at most 50 per request) and allow any scan to be deleted immediately (`DELETE /api/v1/scan/{scan_id}`). A history screen in the UI is not implemented. | P2 | API Test |
| **FR-HST-02** | The system SHALL provide an interactive feedback widget allowing users to rate scan accuracy (Helpful / Thumbs Up, Inaccurate / Thumbs Down) with optional feedback comments. | P2 | UI Test |
| **FR-HST-03** | The system SHALL log anonymized detection telemetry (risk score, triggered indicators, latency) to support continuous algorithmic refinement. | P2 | Log Audit |
| **FR-HST-04** | All uploaded screenshot files MUST be deleted from storage within 30 minutes of scan completion (plus at most one 5-minute purge interval). The purge runs at start-up and every 5 minutes, and also sweeps stray files left in the storage folders. | P1 | Privacy Compliance |
| **FR-HST-05** | Scan records (masked text, findings, feedback) SHALL be deleted after a configurable retention period (default 24 hours; `SCAMLENS_SCAN_TTL_HOURS`, `0` = keep). | P1 | Privacy Compliance |

---

## 5. External Interface Requirements

### 5.1 User Interfaces
- **Layout & Structure:** Single-page application (SPA) design optimized for drag-and-drop file ingestion, accompanied by an interactive inspection dashboard.
- **Responsiveness:** Dynamic layout reflow accommodating standard viewports: Desktop ($1920 \times 1080$, $1440 \times 900$), Tablet ($768 \times 1024$), and Smartphone ($375 \times 812$).
- **Canvas Rendering:** HTML5 Canvas or SVG overlay component enabling responsive, pan-and-zoom exploration of high-resolution screenshots with synchronized bounding boxes.

### 5.2 Hardware & Acceleration Interfaces
- Executes on a standard x86_64 CPU; no GPU is used.
- Recommended: 4 CPU cores, 8 GB RAM, about 1 GB free disk space.

### 5.3 Software Interfaces
- **API Framework:** Python FastAPI providing asynchronous request routing and OpenAPI 3.0 documentation.
- **Computer Vision Runtime:** OpenCV (contour analysis, QR detection) and pyzbar.
- **OCR Engine:** RapidOCR on ONNX Runtime (bundled Thai+Latin model), with Windows OCR (`winocr`) fallback; PyThaiNLP for Thai word segmentation.
- **Database:** SQLite via SQLAlchemy.
- **External services:** none required. The only optional outbound request is short-link expansion to the shortener service itself (FR-URL-05). Live threat feeds (Google Safe Browsing, PhishTank, URLhaus) are a future enhancement.

### 5.4 Communications Interfaces
- The API is bound to `127.0.0.1` and accepts requests only when the `Host` header is a loopback name and, for state-changing requests, the `Origin` is the application itself. No CORS headers are emitted. TLS is required only if the service is deliberately exposed beyond the local machine.
- RESTful HTTP API utilizing standard JSON request and response payloads, supporting standard HTTP status codes (`200 OK`, `400 Bad Request`, `413 Payload Too Large`, `422 Unprocessable Entity`, `500 Internal Error`).

---

## 6. Non-Functional Requirements (NFR)

### 6.1 Performance and Latency
- **NFR-PERF-01:** The 95th percentile ($P95$) end-to-end response time for complete screenshot analysis SHALL be $\le 3000$ milliseconds for images up to $1920 \times 1080$ px.
- **NFR-PERF-02:** The system SHALL support at least 20 concurrent scan requests per server instance without memory exhaustion or request timeout.
- **NFR-PERF-03:** Threat intelligence queries SHALL execute in parallel with a hard non-blocking timeout of 1500 ms.

### 6.2 Detection Accuracy & Quality Benchmarks
- **NFR-ACC-01 (target, not yet validated):** Multimodal Scam Detection F1-Score SHOULD be $\ge 0.92$ on a labeled real-world dataset. No such dataset has been assembled; the only measurements available are the small synthetic corpora described in Section 8.3.
- **NFR-ACC-02:** False Negative Rate (FNR) on verified phishing attacks MUST be $\le 3.5\%$.
- **NFR-ACC-03:** False Positive Rate (FPR) on legitimate transactional alerts MUST be $\le 5.0\%$.
- **NFR-ACC-04:** QR code detection recall on clear screenshots SHALL exceed $98\%$.

### 6.3 Security and Privacy
- **NFR-SEC-01:** The system MUST NOT store plaintext sensitive credentials or unmasked payment card numbers in persistent database storage.
- **NFR-SEC-02:** Uploaded screenshot files MUST be stored under a server-generated random name inside the application's own `storage/` folder; the client-supplied file name MUST never be used to build a path, and only files inside that folder may be served or deleted.
- **NFR-SEC-03:** Automated ephemeral retention policies MUST purge scan image artifacts after 30 minutes.
- **NFR-SEC-04:** Any outbound request MUST use HTTPS with certificate verification, MUST only target a vetted public address, and MUST NOT carry cookies or credentials. The application holds no API keys or secrets.
- **NFR-SEC-05:** The web UI MUST treat all scan output as untrusted: text is HTML-escaped or assigned via `textContent`, a Content-Security-Policy forbids inline and third-party scripts, and the page loads no third-party resources.
- **NFR-SEC-06:** Uploads MUST be bounded: 15 MB body size (enforced while reading), 40 megapixels decoded size (checked before decoding), PNG / JPEG / WEBP decoders only. Error responses MUST NOT reveal internal exception text.

### 6.4 Usability and Accessibility
- **NFR-USE-01:** The user interface MUST comply with **WCAG 2.1 Level AA** accessibility standards, including keyboard navigation, color contrast ratios ($\ge 4.5:1$ for normal text), and screen reader ARIA labels.
- **NFR-USE-02:** In usability evaluations with non-technical users, the platform SHALL achieve a System Usability Scale (SUS) score $\ge 80/100$.
- **NFR-USE-03:** Technical cybersecurity terminology MUST be translated into plain English across all primary user cards.

### 6.5 Reliability and Availability
- **NFR-REL-01:** System availability SHALL achieve $\ge 99.5\%$ operational uptime.
- **NFR-REL-02:** Degradation of third-party threat feeds MUST NOT cause 500 errors; the system must gracefully fall back to local heuristic analysis.

---

## 7. Requirements Traceability Matrix (RTM)

| Requirement ID | Subsystem | Design Phase Target | Verification Method | Acceptance Criterion Ref |
| :--- | :--- | :--- | :--- | :--- |
| **FR-IMG-01 - 05** | Ingestion & Preprocessing | `backend/services/image_preprocessor.py` | Unit & Integration Test | AC-IMG-01 to AC-IMG-04 |
| **FR-CV-01 - 05** | Computer Vision (OpenCV + OCR grounding) | `backend/services/cv_detector.py` | Unit Tests | AC-CV-01 to AC-CV-04 |
| **FR-OCR-01 - 05** | OCR Text Extraction | `backend/services/ocr_engine.py` | Integration Test | AC-OCR-01 to AC-OCR-03 |
| **FR-QR-01 - 04** | QR Detection & Decoding | `backend/services/qr_decoder.py` | Unit & Functional Test | AC-QR-01 to AC-QR-03 |
| **FR-URL-01 - 08** | URL Heuristics & Threat | `backend/services/url_analyzer.py` | API Test & Unit Test | AC-URL-01 to AC-URL-05 |
| **FR-BRD-01 - 05** | Brand Verification | `backend/services/brand_matcher.py`, `brand_aliases.py`| Automated Test Suite | AC-BRD-01 to AC-BRD-03 |
| **FR-NLP-01 - 07** | NLP Intent Analysis | `backend/services/nlp_analyzer.py` | Classifier Test Matrix | AC-NLP-01 to AC-NLP-04 |
| **FR-RSK-01 - 07** | Scam Risk Engine | `backend/services/risk_engine.py` | Algorithmic Unit Tests | AC-RSK-01 to AC-RSK-05 |
| **FR-XAI-01 - 05** | Explainability & Overlays | `backend/services/xai_generator.py` | Visual QA & UX Study | AC-XAI-01 to AC-XAI-03 |
| **FR-REC-01 - 04** | Remediation Guidance | `backend/services/remediation_engine.py` | Review & Content Test | AC-REC-01 to AC-REC-02 |
| **NFR-PERF-01 - 03**| Performance & Latency | Architecture Baseline | Load & Stress Testing | AC-NFR-01 |
| **NFR-ACC-01 - 04** | Accuracy Benchmarks | Model Validation | Test Dataset Validation | AC-NFR-02 |
| **NFR-SEC-01 - 06** | Security & Privacy | Security Controls | Penetration & Audit | AC-NFR-03 |
| **NFR-USE-01 - 03** | Usability & Accessibility| Frontend Design System | Accessibility & SUS | AC-NFR-04 |

---

## 8. As-Built Implementation Notes & Known Limitations (v1.3)

This section records how the delivered software differs from the original design intent. Where it
conflicts with wording elsewhere in the project documents, **this section and the source code are authoritative.**

### 8.1 What the system is
- A **local, single-user** web application: a FastAPI server bound to `127.0.0.1` that serves a static HTML/CSS/JS front end. There are no user accounts, no cloud services and no API keys.
- Detection is **rule-based and deterministic**: regular-expression cue lists, URL structure heuristics, a brand catalog with official domains, and classical image processing. There is **no trained machine-learning classifier** for scams, logos or UI elements. OCR is the only neural component (RapidOCR / ONNX).
- Data lives in a local SQLite file (`sdcv.db`) and a local `storage/` folder.

### 8.2 Known limitations
| Area | Limitation |
| :--- | :--- |
| Scam wording | Only wording covered by the cue lists is recognised. A scam phrased in a novel way, or in an unsupported language, can score LOW. A LOW result is never a guarantee. |
| Languages | Thai and English have the broadest coverage. Spanish, French, German, Chinese and Japanese have a much smaller set of cues. Other languages are reported as unsupported. |
| Brands | Impersonation checks only cover the 60 brands in the catalog. A fake notice from an unlisted organisation is judged on wording and link structure alone. |
| E-mail senders | Sender checks read the picture or text only. They cannot verify the technical headers of an e-mail (SPF, DKIM), and they need the sender details to be visible. |
| Logos | Brands are recognised from their written name. Picture-only logos are not recognised. |
| UI elements | Input boxes and buttons are found by contour analysis, which works on clean screenshots but can miss borderless or gradient-styled controls. |
| Threat intelligence | The malicious-domain list is a small seeded demonstration list (16 entries). It is not updated from live feeds. |
| Links | Link destinations are never opened, so page content is not inspected. Unknown, plain-looking domains with no suspicious structure are not flagged. |
| OCR | Very small, stylised or low-contrast text may be misread; a misread domain can cause a missed or wrong finding. When little or nothing is readable the result says so. |
| Japanese screenshots | The bundled OCR models miss much of the kana, so Japanese images are read only in part and the result shows a notice. Pasted Japanese text is analysed in full. |
| OCR targets | The word error rate (AC-OCR-01) and OCR-only time targets have not been benchmarked. |
| Public suffixes | A compact built-in list of two-level suffixes is used instead of the full Public Suffix List. |
| Accuracy | No labeled real-world dataset exists for this project, so NFR-ACC targets are unverified. |

### 8.3 Measured detection quality (synthetic corpora, text pipeline)
| Corpus | Before v1.2 | After v1.2 |
| :--- | :--- | :--- |
| Tuning corpus: 34 scam + 24 legitimate messages (used while adjusting rules) | 41 / 58 correct | 58 / 58 correct |
| Held-out corpus: 25 scam + 20 legitimate messages, written after tuning | not measured | first run: 21 / 25 scams rated HIGH or CRITICAL, 20 / 20 legitimate rated LOW; after generalising four rules: 25 / 25 and 20 / 20 |

"Correct" means a scam is rated HIGH or CRITICAL and a legitimate message is rated LOW. These corpora are small and hand-written by the developers; they demonstrate regression coverage, **not** real-world accuracy. A subset is kept as an automated regression suite in `tests/test_detection_accuracy.py`.

**Speed (v1.3, one Windows PC):** 21 scans of the six demo screenshots and one text-heavy 1920x1080 image took 1.4 s at the median, 2.6 s at the 95th percentile and 4.2 s at worst (first scan of the largest image). Twenty simultaneous scans all succeeded, the last after 11.8 s. The longest accepted text (50,000 characters) took at most 2.5 s across 19 worst-case inputs. This is a small local measurement, not a formal load test.

### 8.4 Security controls (summary)
| Risk | Control |
| :--- | :--- |
| Script injection through scanned content (stored XSS) | All scan output is HTML-escaped or set with `textContent`; CSP `script-src 'self'`; no third-party resources |
| Other websites calling the local API | No CORS headers; `Origin` (host and port) and `Sec-Fetch-Site` check on state-changing requests |
| DNS rebinding | `Host` header allow-list (loopback names only) |
| Server-side request forgery via short links | Only known shortener hosts are contacted, over HTTPS, at a pre-verified public IP; redirects are read, never followed; can be disabled |
| Malicious uploads | Magic-byte check, 15 MB streaming limit, 40-megapixel pre-decode limit, restricted decoders, server-generated file names |
| Denial of service by crafted text | All patterns have bounded length, so the longest accepted text stays fast |
| Sensitive data at rest | Card numbers, Thai IDs and password/OTP values (also inside links) masked before storage; screenshots deleted after 30 minutes; scan records deleted after 24 hours; SQLite `secure_delete` |
| Information leakage | Generic error messages; API responses sent with `Cache-Control: no-store` |

Residual risks: the database and screenshots are **not encrypted at rest** and are readable by any program running under the same Windows account; there is no authentication, so the application must not be exposed on a network without a protecting reverse proxy.
