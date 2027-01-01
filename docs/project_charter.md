# Project Charter: Tellbait (Multimodal Scam & Phishing Detection Platform)

**Document Version:** 1.1  
**Project Lead:** Aeint Kyi Pyar Soe  
**Date of Ratification:** September 2026  
**Status:** Approved  

---

> **As-built note (v1.3, December 2026):** this charter describes the original project plan. The delivered software differs in three planned areas: (1) UI-element and brand detection use OpenCV contour analysis plus OCR text grounding instead of a trained YOLOv8 / Detectron2 model; (2) OCR uses RapidOCR on ONNX Runtime instead of PaddleOCR / EasyOCR; (3) threat intelligence is a local seeded list, with no live Google Safe Browsing / PhishTank / URLhaus integration. The F1 $\ge 0.92$ objective has not been validated on real-world data. See Section 8 of `requirements_specification.md` for the as-built description, limitations and measurements.


## 1. Executive Summary

Digital fraud, social engineering, and phishing attacks have escalated exponentially in sophistication. Modern threat actors leverage high-fidelity brand impersonation, visual mimicking, homoglyph domain disguises, and psychological urgency to manipulate internet users. While cybersecurity professionals can spot malicious indicators, non-technical users—including elderly individuals, students, digital payment consumers, and small business employees—routinely fall victim to deceptive messages, fake login portals, and QR-based phishing (quishing).

**Tellbait** addresses this vulnerability by delivering an Explainable AI (XAI) verification platform. Rather than requiring users to parse complex domain architectures or header signatures, Tellbait allows users to upload screenshots or paste copied text directly from suspicious emails, SMS messages, websites, or chats. By unifying multimodal **Computer Vision (CV)**, **Optical Character Recognition (OCR)**, **Natural Language Processing (NLP)**, **Domain & Threat Intelligence Analysis**, and a transparent **Scam Risk Engine**, the platform provides real-time risk scores, visual bounding-box evidence, line-by-line threat attribution, and human-understandable guidance before the user interacts with malicious assets.

---

## 2. Project Purpose & Business Case

### 2.1 Problem Statement
Conventional anti-phishing solutions primarily operate at the network boundary (email secure gateways, DNS firewalls, or browser extension blocklists). However, attacks targeting personal mobile channels (SMS, WhatsApp, Telegram, printed or screen-displayed QR codes, and in-app web views) bypass conventional perimeter filters. Non-technical users confronted with these attacks struggle with:
1. **Visual Authenticity Trap:** Authentic-looking company logos, layouts, and brand color palettes overshadow technical warning signs.
2. **Psychological Manipulation:** Panic-inducing cues ("Account Suspended in 24 Hours", "Unauthorized Wire Transfer") impair critical evaluation.
3. **Lack of Actionable Explainability:** Existing antivirus or security tools generate opaque warnings ("Page Blocked - Threat Detected") without educating the user on *why* the message is fraudulent or *what steps* must be taken next.

### 2.2 Proposed Solution & Value Proposition
Tellbait provides an accessible, non-intrusive second opinion:
- **Zero Configuration / Dual Ingestion:** Users can either drop a screenshot or paste copied text directly.
- **Multimodal Triangulation:** The system fuses visual layout indicators (logo, password input fields), extracted textual semantics (threats, urgent demands), and structural network indicators (mismatched domains, deceptive TLDs, QR destinations).
- **Explainability & Education:** Generates an annotated screenshot with highlight boxes or line-by-line sentence risk attributions accompanied by plain-language explanations, transforming security alerts into digital literacy moments.

---

## 3. Project Objectives & Success Metrics

| Dimension | Specific Objective | Target KPI / Metric |
| :--- | :--- | :--- |
| **Detection Performance** | Deliver high-accuracy identification of scam screenshots and text messages across multiple attack vectors (banking, delivery, credential theft). | Multimodal F1-Score $\ge 0.92$; False Negative Rate (FNR) $\le 3.5\%$; False Positive Rate (FPR) $\le 5.0\%$. |
| **System Latency** | Enable rapid decision support so users do not bypass inspection due to waiting delays. | End-to-end processing latency $\le 3.0$ seconds for standard screenshots and $\le 1.0$ second for copied text. |
| **Explainability & Clarity** | Ensure non-technical users comprehend the risk factors and do not misinterpret benign warnings. | $\ge 85\%$ user comprehension rate in usability trials; System Usability Scale (SUS) score $\ge 80/100$. |
| **Safety Calibration** | Prevent user overconfidence; enforce conservative messaging regarding low-risk scans. | $0\%$ occurrences of absolute safety claims (e.g., prohibition of "Completely Safe" phrasing). |
| **Platform Availability** | Provide a reliable web service accessible via desktop and mobile viewports. | Service uptime $\ge 99.5\%$ during operational windows. |

---

## 4. Project Scope

```
                ┌────────────────────────────────────────────────────────┐
                │                     TELLBAIT SCOPE                     │
                └────────────────────────────────────────────────────────┘
                                            │
        ┌───────────────────────────────────┴───────────────────────────────────┐
        ▼                                                                       ▼
  [ IN-SCOPE ]                                                           [ OUT-OF-SCOPE ]
  ├── Screenshot Ingestion (PNG, JPG, WEBP)                              ├── Active Browser DOM Scraping / Automation
  ├── Direct Copied Text Ingestion (SMS, Email, Chat, Links)             ├── Real-time Network MITM Packet Sniffing
  ├── Multimodal Computer Vision & Object Detection                      ├── Autonomous Bank Account Freezing / Legal Action
  ├── OCR Text & Structural Extraction                                   ├── Native Mobile OS Driver / Deep Kernel Monitoring
  ├── QR Code Detection & Redirection Unravelling                         ├── Enterprise SIEM / SOAR Full Integration (v1)
  ├── Brand Impersonation & Logo-Domain Mismatch                         └── Automatic User Credential Recovery Services
  ├── NLP Social Engineering Intent & Sentence Classification
  ├── Explainable AI Bounding Box & Text Line Overlays
  └── Plain-Language Action Recommendations
```

### 4.1 In-Scope Deliverables
1. **Core Detection Microservices:**
   - Computer Vision Object Detection model (Logos, Forms, QR codes, Password fields).
   - High-throughput OCR engine with bounding box coordinate preservation.
   - QR code detection, decoding, and destination validation.
   - Domain heuristic analyzer (typosquatting, homoglyphs, entropy, TLD risk).
   - Threat intelligence integration (Google Safe Browsing, PhishTank, URLhaus).
   - NLP semantic classifier for psychological manipulation detection.
2. **Scam Risk Engine:** Weighted multi-factor risk computation algorithm yielding calibrated scores (0–100) and risk tiers (Low, Medium, High, Critical).
3. **User Interface (Web):**
   - Drag-and-drop screenshot submission with mobile responsiveness.
   - Interactive Visual Inspector displaying overlay bounding boxes.
   - Explainability cards detailing specific violation rules.
   - Actionable remediation checklist ("What you should do right now").
4. **Documentation & Validation:**
   - Architecture & Requirements Specifications, Database Schema, Acceptance Criteria, Usability Survey findings, and Academic Research summary.

### 4.2 Out-of-Scope (Future Phases)
- Active network interception or client-side VPN filtering.
- Automated credential revocation or communication with target banks.
- Native mobile system daemon with automated background screenshot capture. (Version 1.4 added an Android app, in which the user shares each picture or message themselves.)

---

## 5. Stakeholder Analysis & RACI Matrix

### 5.1 Key Stakeholders
- **Academic Sponsors / Faculty Advisors:** Supervise research integrity, algorithm validity, and compliance with data governance.
- **Project Lead & AI Engineer:** Direct model training, computer vision pipelines, and system integration.
- **Frontend / UX Engineer:** Design human-centric interfaces tailored to non-technical demographics.
- **Cybersecurity Subject Matter Experts (SMEs):** Define indicator weights, heuristic rules, and threat signatures.
- **End-User Cohorts:** Non-technical consumers, university students, senior citizens providing evaluation feedback.

### 5.2 RACI Matrix

| Project Milestone / Activity | Academic Sponsor | Project Lead | AI Engineer | UX/UI Lead | Security SME | End Users |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Requirements & Architecture Definition | A | R | C | C | C | I |
| CV & OCR Pipeline Development | I | A | R | I | C | I |
| Heuristics & Threat Engine Design | I | A | C | I | R | I |
| User Interface & Interaction Design | I | A | I | R | I | C |
| Explainability & Visual Overlay | I | A | R | R | C | I |
| Usability Testing & Survey Execution | C | A | I | R | I | R |
| Final Acceptance & Launch Gate | A | R | C | C | C | I |

*Legend: R = Responsible, A = Accountable, C = Consulted, I = Informed*

---

## 6. Project Timeline & Milestone Roadmap

```mermaid
flowchart LR
    M1["Milestone 1<br/>Inception & Architecture<br/>(Weeks 1-3)"]
    M2["Milestone 2<br/>CV, OCR & NLP Engine<br/>(Weeks 4-7)"]
    M3["Milestone 3<br/>Risk Engine & Threat Intel<br/>(Weeks 8-10)"]
    M4["Milestone 4<br/>UI & Interactive Inspector<br/>(Weeks 11-13)"]
    M5["Milestone 5<br/>User Evaluation & Sign-off<br/>(Weeks 14-16)"]

    M1 --> M2 --> M3 --> M4 --> M5
```

- **Milestone 1: Project Setup & Baseline Specification (Weeks 1–3)**
  - Requirements baseline, design thinking validation, environment configuration, brand logo benchmark dataset compilation.
- **Milestone 2: Perception Pipeline Implementation (Weeks 4–7)**
  - YOLOv8/Detectron2 object detection training for UI elements & brand logos; OCR coordinate extraction integration; QR decoder pipeline.
- **Milestone 3: Analytical Engine & Intelligence (Weeks 8–10)**
  - NLP semantic rule classifier; URL heuristic and threat intelligence API connector; multi-factor risk calibration algorithm.
- **Milestone 4: Full-Stack Integration & XAI Visualizer (Weeks 11–13)**
  - REST API endpoint deployment, reactive web frontend, dynamic SVG/Canvas bounding box visual inspector, safety recommendation generator.
- **Milestone 5: Empirical Testing, Benchmarking & Launch (Weeks 14–16)**
  - Benchmark evaluation on 500+ test screenshots (phishing vs. legitimate); human user evaluation (SUS & Likert survey); final project defense and artifact sign-off.

---

## 7. Assumptions, Dependencies & Constraints

### 7.1 Assumptions
1. Users have the capability to capture standard screen captures (PNG/JPG) using device-native shortcuts.
2. Threat intelligence services (Google Safe Browsing, PhishTank, URLhaus) provide accessible developer APIs or local database mirrors.
3. The vast majority of visual phishing attempts targeting consumers imitate a identifiable set of top-tier brands (financial institutions, major cloud providers, logistics couriers, e-commerce platforms).

### 7.2 Dependencies
- Availability of open-source computer vision models (e.g., Ultralytics YOLOv8, PaddleOCR / EasyOCR).
- External threat feed uptime and API rate limits.
- Compliance with local privacy regulations (GDPR/PDPA) regarding uploaded image text.

### 7.3 Constraints
- **Hardware/Budget:** Inference must execute efficiently on commodity CPU / mid-tier GPU instances without requiring enterprise compute clusters.
- **Privacy Enforcement:** No personally identifiable information (PII) extracted from screenshots shall be permanently retained or used for unconsented model training.
- **Language Scope (v1):** Primary optimization for English-language interfaces and messaging, with architecture extensible to multilingual support.

---

## 8. Risk Management Matrix

| Risk ID | Description | Severity | Probability | Mitigation Strategy |
| :---: | :--- | :---: | :---: | :--- |
| **RSK-01** | **False Negative Risk:** Sophisticated zero-day phishing bypasses heuristics, leading a user to trust a malicious link. | **Critical** | Low | Calibrate thresholds conservatively. Enforce non-absolute safety disclaimers: never declare "Safe", only "Few Indicators Detected". Always include general vigilance checklist. |
| **RSK-02** | **False Positive on Legitimate Invoices/Alerts:** Benign banking communications flagged as scam due to urgency wording. | **High** | Medium | Implement domain whitelist validation. If the sender domain strictly matches the authenticated official domain, suppress urgency risk penalties. |
| **RSK-03** | **OCR Degradation on Low-Resolution Images:** Blurry or scaled mobile screenshots cause garbled text or missing URLs. | **Medium** | High | Integrate automated image pre-processing (adaptive thresholding, super-resolution, contrast enhancement) before passing to OCR engine. |
| **RSK-04** | **API Latency Bottlenecks:** External threat intelligence lookups introduce multi-second latency spikes. | **Medium** | Medium | Implement asynchronous parallel queries, aggressive in-memory Redis caching of domain reputation results, and a 1.5s hard timeout on external lookups. |
| **RSK-05** | **User Data Privacy Violation:** Users inadvertently upload screenshots containing private chats, financial balances, or personal photos. | **Critical** | Low | Implement automated client-side pre-upload warnings; scrub detected PII in OCR pipelines; enforce ephemeral storage policies (auto-purge uploaded raw images after session expiration). |

---

## 9. Governance and Sign-Off

The Project Charter serves as the authoritative agreement establishing project baseline, resource commitment, and operational boundaries. Changes to scope, timeline, or architecture shall undergo structured Change Request (CR) reviews approved by the Project Sponsor and Project Lead.

| Role | Name | Signature / Approval Status | Date |
| :--- | :--- | :---: | :--- |
| **Project Lead** | Aeint Kyi Pyar Soe | *Approved (Electronic)* | 2026-09-26 |