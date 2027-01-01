# UI Design & UI Requirements Specification
## Tellbait: Multimodal Scam & Phishing Detection Platform

**Document Version:** 1.2  
**Design Standard:** WCAG 2.1 Level AA / Human-Centered Cognitive Accessibility  
**Status:** Approved  
**Date:** December 2026  

---

## 1. UI/UX Design Philosophy & Principles

The user interface of **Tellbait** is engineered specifically for non-technical users, elderly citizens, and individuals experiencing stress or anxiety during a potential cybersecurity encounter.

```mermaid
graph LR
    P1[1. Non-Alarmist Vigilance] --> UI[Tellbait User Experience]
    P2[2. Progressive Disclosure] --> UI
    P3[3. Visual Evidence First] --> UI
    P4[4. Zero Cybersecurity Jargon] --> UI
    P5[5. Clear Behavioral Prescriptions] --> UI
```

### Core Design Tenets
1. **Non-Alarmist Vigilance:** Threat indicators are rendered with clear visual authority without invoking paralyzing panic. Alerts explain risks calmly and objectively.
2. **Progressive Disclosure:** Results unfold in structured layers:
   - **Level 1 (Glanceable):** Risk Score meter, severity tier, and 1-sentence bottom-line takeaway.
   - **Level 2 (Visual Proof):** Interactive screenshot with color-coded bounding boxes.
   - **Level 3 (Understanding):** Layman explanation cards detailing *why* each item is suspicious.
   - **Level 4 (Action):** Concrete, numbered checklist of what to do right now.
3. **Strict Safety Guardrail ("Safe" Prohibition):** The UI NEVER displays the words *"Completely Safe"*, *"100% Clean"*, or green checkmarks that could lull the user into false security. Instead, scores below 25 display `"Few Scam Indicators Detected"`, accompanied by an explicit reminder to verify the sender.
4. **Zero Cybersecurity Jargon:** Complex terms are translated into everyday language:
   - *Instead of "Homoglyph domain spoofing":* `"Lookalike website address trying to impersonate another company."`
   - *Instead of "Credential harvesting form":* `"Form asking for your secret password."`
   - *Instead of "Quishing URL redirect":* `"QR code directing you to an unverified website."`

---

## 2. Design System & Visual Tokens

### 2.1 Color Palette & Semantic Meaning

| Token Name | Hex Code | Meaning / Usage Context | Accessibility Ratio |
| :--- | :---: | :--- | :---: |
| `color-risk-critical` | `#DC2626` | Critical Threat (Scores 76–100); Malicious domain confirmed | $\ge 5.1:1$ on `#FFFFFF` |
| `color-risk-high` | `#EA580C` | High Threat (Scores 51–75); Brand impersonation or credential trap | $\ge 4.6:1$ on `#FFFFFF` |
| `color-risk-medium` | `#D97706` | Medium Caution (Scores 26–50); Suspicious urgency or unknown links | $\ge 4.5:1$ on `#FFFFFF` |
| `color-risk-low` | `#15803D` | Low Risk (Scores 0–25); Few indicators found (Vigilance state) | $\ge 4.8:1$ on `#FFFFFF` |
| `color-brand-primary` | `#2563EB` | Primary interface accents, buttons, and navigation | $\ge 4.5:1$ on `#FFFFFF` |
| `color-bg-base` | `#0F172A` / `#F8FAFC` | Dark / Light theme canvas background | $\ge 12:1$ contrast |
| `color-surface-card` | `#1E293B` / `#FFFFFF` | Elevated card surfaces and modals | High elevation contrast |

### 2.2 Typography Scale (System Font Stack)

> The UI uses the operating system's own fonts (`Segoe UI`, `-apple-system`, `Roboto`, falling back to `sans-serif`; `Inter` is used only if it is already installed). No web fonts are downloaded, so the page makes no third-party requests and works offline.
- **H1 (Hero / Risk Tier):** 32px / 2.0rem, Bold (`font-weight: 700`), Line Height 1.2
- **H2 (Section Headers):** 24px / 1.5rem, Semi-Bold (`font-weight: 600`), Line Height 1.3
- **H3 (Card Titles):** 18px / 1.125rem, Semi-Bold (`font-weight: 600`), Line Height 1.4
- **Body Regular:** 16px / 1.0rem, Regular (`font-weight: 400`), Line Height 1.5 (High readability for seniors)
- **Caption / Metadata:** 14px / 0.875rem, Medium (`font-weight: 500`), Line Height 1.4

### 2.3 Visual Highlighting & Bounding Box Tokens
- **Bounding Box Stroke:** 3px solid line with rounded corners (`border-radius: 4px`).
- **Interactive State (Hover/Focus):** Box border expands to 4px with an animated pulse glow (`box-shadow: 0 0 12px currentColor`).
- **Badge Indicator Tag:** Numbered badge placed beside each bounding box, outside the text it marks. The numbers are those of the finding cards; findings about the same spot share one box (e.g., `[1,2,4]`). The title and reason appear in the tooltip and the card.

---

## 3. Information Architecture & User Flow

```mermaid
flowchart TD
    Start([User Receives Suspicious Message]) --> Step1[1. Open SD-CV Web Interface]
    Step1 --> Step2{How to Submit?}
    Step2 -->|Option A| DragDrop[Drag & Drop Screenshot]
    Step2 -->|Option B| PasteClipboard[Paste from Clipboard Ctrl+V]
    Step2 -->|Option C| BrowseFile[Select File from Device]
    Step2 -->|Option D| DemoSample[Click Sample Scam Example]
    
    DragDrop & PasteClipboard & BrowseFile & DemoSample --> Step3[2. Processing Screen & Live Checklist]
    
    Step3 --> Step4[3. Results Dashboard]
    
    subgraph "Results Exploration"
        Step4 --> ViewScore[Review Risk Score Gauge & Verdict]
        Step4 --> ViewInspector[Inspect Highlighted Screenshot]
        Step4 --> ViewCards[Read Plain-English Finding Cards]
        Step4 --> ViewAdvice[Read Step-by-Step Action Guide]
    end

    ViewAdvice --> Step5{User Action}
    Step5 -->|User Avoids Scam| Success[Safe Outcome]
    Step5 -->|User Fears Compromise| Emergency[Follow Emergency Recovery Steps]
    Step4 --> Feedback[Submit Accuracy Feedback Thumbs Up / Down]
```

---

## 4. Screen-by-Screen Specifications & Wireframes

### 4.1 Screen 1: Dashboard & Ingestion Landing Page

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│  🛡️ Tellbait | AI Phishing & Fraud Detector                     [ Help ] [ ⚙ ]│
├──────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│       Is This Message or Website a Scam? Let's Check It.                     │
│       Upload a screenshot or paste copied text directly. We analyze trickery,│
│       fake links, and brand impersonation in seconds.                        │
│                                                                              │
│   [ 📸 Screenshot / Image (Active) ]     [ 📝 Paste Copied Text ]            │
│                                                                              │
│   ┌──────────────────────────────────────────────────────────────────────┐   │
│   │                                                                      │   │
│   │                         📁                                           │   │
│   │              Drag & drop your screenshot here                        │   │
│   │                                                                      │   │
│   │             [ Browse Image File ]    or press Ctrl + V               │   │
│   │                                                                      │   │
│   │   Supported: PNG, JPG, WEBP (Max 15MB)                               │   │
│   │   🔒 Images are analyzed securely and automatically purged in 30 min.│   │
│   │                                                                      │   │
│   └──────────────────────────────────────────────────────────────────────┘   │
│                                                                              │
│   ── OR IN COPIED TEXT MODE: ──                                              │
│   ┌──────────────────────────────────────────────────────────────────────┐   │
│   │ Paste Copied Text: SMS messages, emails, chats, or unverified links  │   │
│   │ ┌──────────────────────────────────────────────────────────────────┐ │   │
│   │ │ URGENT: Your PayPal account has been suspended. Click here...    │ │   │
│   │ └──────────────────────────────────────────────────────────────────┘ │   │
│   │ [ 📋 Paste from Clipboard ]            [ 🔍 Analyze Copied Text ]    │   │
│   └──────────────────────────────────────────────────────────────────────┘   │
│                                                                              │
│   Or test with realistic example screenshots:                                │
│   [ 🔍 Fake Bank SMS ]   [ 🔍 Fake Netflix Email ]   [ 🔍 Delivery QR Scam ] │
│                                                                              │
└──────────────────────────────────────────────────────────────────────────────┘
```

#### Interactive Behaviors:
- **Input Mode Switching:** Tabs allow switching between image dropzone and direct text paste card.
- **Universal Clipboard Listener:** Pressing `Ctrl + V` anywhere on the window automatically consumes clipboard images or populates the text paste area.
- **Drag-and-Drop Feedback:** Active drag-over triggers an animated blue border and translucent backdrop overlay.
- **Immediate Character Counter & Validation:** Text mode features a real-time character counter and enables the scan button when minimum length ($\ge 3$ chars) is met.

---

### 4.2 Screen 2: Processing & Pipeline Progress State

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│  🛡️ SD-CV | Scam Detection System                                            │
├──────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│                   Analyzing Your Screenshot...                               │
│                   Please hold on while our AI checks the image.              │
│                                                                              │
│             ┌───────────────────────────────────────────────────┐            │
│             │ ████████████████████████░░░░░░░░░░░░░░░   65%     │            │
│             └───────────────────────────────────────────────────┘            │
│                                                                              │
│             ✅ 1. Reading image text and layout...                           │
│             ✅ 2. Scanning for company logos and QR codes...                 │
│             🔄 3. Checking website links against official records...         │
│             ⏳ 4. Evaluating scam patterns and urgency tricks...             │
│                                                                              │
└──────────────────────────────────────────────────────────────────────────────┘
```

#### Interactive Behaviors:
- **Progressive Checklist:** Each subsystem lights up with a green checkmark as its microservice finishes, giving the user transparent visibility into the analysis.
- **Aria Live Region:** Screen readers announce stage completions dynamically (`aria-live="polite"`).

---

### 4.3 Screen 3: Primary Risk Overview & Verdict Dashboard

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│  🛡️ SD-CV | Scam Detection System                         [ New Scan ] [ 🖨️ ]│
├──────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│   ┌──────────────────────────────────────────────────────────────────────┐   │
│   │  🔴 CRITICAL SCAM RISK DETECTED                                      │   │
│   │                                                                      │   │
│   │      [=== GAUGE: 91 / 100 ===]             Risk Tier: CRITICAL       │   │
│   │                                                                      │   │
│   │  Bottom Line:                                                        │   │
│   │  This screenshot is very likely a dangerous phishing attack. It uses │   │
│   │  a fake PayPal logo and creates panic to trick you into entering     │   │
│   │  your password on an unauthorized website.                           │   │
│   └──────────────────────────────────────────────────────────────────────┘   │
│                                                                              │
│   [ 👁️ Visual Inspector ]   [ 📋 Threat Breakdown (4) ]   [ 🛡️ Action Guide ]│
│                                                                              │
└──────────────────────────────────────────────────────────────────────────────┘
```

#### Low-Risk Screen Variant (Safety Guardrail in Action):
```text
│   ┌──────────────────────────────────────────────────────────────────────┐   │
│   │  🟢 FEW SCAM INDICATORS DETECTED                                     │   │
│   │                                                                      │   │
│   │      [=== GAUGE: 12 / 100 ===]             Risk Tier: LOW            │   │
│   │                                                                      │   │
│   │  Bottom Line:                                                        │   │
│   │  No strong scam patterns or fake links were found in this image.     │   │
│   │  ⚠️ NOTE: Even with low risk, always confirm who sent the message    │   │
│   │  before sharing passwords or sending money.                          │   │
│   └──────────────────────────────────────────────────────────────────────┘   │
```

---

### 4.4 Screen 4: Interactive Visual & Text Inspector

#### Option A: Screenshot Visual Canvas Inspector (When Scanned via Image)
```text
┌──────────────────────────────────────────────────────────────────────────────┐
│  VISUAL INSPECTOR                             [ Zoom + ] [ Zoom - ] [ Reset ]│
├───────────────────────────────────────┬──────────────────────────────────────┤
│                                       │  SUSPICIOUS HIGHLIGHTS (Click to see)│
│  ┌─────────────────────────────────┐  │                                      │
│  │ ┌─────────┐ (1) Fake Logo       │  │  🔴 (1) Brand Impersonation          │
│  │ │ PayPal  │                     │  │  Logo says PayPal, but domain is:    │
│  │ └─────────┘                     │  │  paypal-secure-update.xyz            │
│  │                                 │  │  ----------------------------------  │
│  │ ┌─────────────────────────────┐ │  │  🔴 (2) Suspicious Website Link      │
│  │ │ ! Your account is SUSPENDED │ │  │  The website does not belong to      │
│  │ └─────────────────────────────┘ │  │  PayPal (official: paypal.com).      │
│  │   (3) Panic / Urgency Trick     │  │  ----------------------------------  │
│  │                                 │  │  🟠 (3) Urgent Panic Language        │
│  │ Click here to unlock:           │  │  Uses scare tactics to force you to  │
│  │ ┌─────────────────────────────┐ │  │  act without thinking.               │
│  │ │ paypal-secure-update.xyz    │ │  │  ----------------------------------  │
│  │ └─────────────────────────────┘ │  │  🟠 (4) Credential Input Form        │
│  │   (2) Fake Website Link         │  │  Attempts to steal your password.    │
│  │                                 │  │                                      │
│  │ ┌─────────────────────────────┐ │  │  [ Toggle All Boxes: ON ]            │
│  │ │ [Password Field]            │ │  │                                      │
│  │ └─────────────────────────────┘ │  │                                      │
│  │   (4) Password Form Trap        │  │                                      │
│  └─────────────────────────────────┘  │                                      │
└───────────────────────────────────────┴──────────────────────────────────────┘
```

#### Option B: Message Text Inspector (When Scanned via Copied Text)
```text
┌──────────────────────────────────────────────────────────────────────────────┐
│  📝 MESSAGE TEXT ANALYSIS                    Line-by-Line Threat Inspection  │
├──────────────────────────────────────────────────────────────────────────────┤
│  ┌────────────────────────────────────────────────────────────────────────┐  │
│  │  [ ⚠️ URGENCY ]                                             +20 Risk   │  │
│  │  "URGENT: Your PayPal account has been limited due to activity."       │  │
│  │  Creates false panic to force hasty decision-making.                   │  │
│  ├────────────────────────────────────────────────────────────────────────┤  │
│  │  [ ⚠️ CREDENTIAL TRAP ]                                     +25 Risk   │  │
│  │  "Please click here immediately to restore access: http://paypal... "  │  │
│  │  Directs victim to unverified external domain mimicking official brand │  │
│  ├────────────────────────────────────────────────────────────────────────┤  │
│  │  [ 🟢 NEUTRAL ]                                                        │  │
│  │  "Thank you for being a valued customer."                              │  │
│  └────────────────────────────────────────────────────────────────────────┘  │
└──────────────────────────────────────────────────────────────────────────────┘
```

#### Interactive Behaviors:
- **Automatic Context Adaptation:** When an image is scanned, the pan-and-zoom screenshot stage is rendered. When text is scanned directly, `#textInspectorView` renders structured sentence threat rows.
- **Bi-Directional Highlighting:** Clicking or hovering over any finding card or highlighted sentence illuminates corresponding evidence.
- **Pan and Zoom:** Users can zoom up to 5x with the `+` / `-` buttons or `Ctrl` + mouse wheel and drag to move the image. On phones the browser's own pinch zoom applies.
- **Overlay Toggle:** In image mode, a switch toggles between `"Annotated View"` and `"Original Screenshot"`.

---

### 4.5 Screen 5: Threat Breakdown & Plain-Language Explanation Cards

Each card uses standardized visual indicators, layperson explanations, and concrete evidence:

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│  THREAT BREAKDOWN                                                            │
├──────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│  🔴 1. Website Address Does Not Match Company                                │
│     Detected Company: PayPal                                                 │
│     Link Found in Message: https://paypal-secure-update.xyz/login            │
│     Official Website: https://www.paypal.com                                 │
│                                                                              │
│     Why this is dangerous:                                                   │
│     Scammers create website names that contain real company words to trick   │
│     you. However, anyone can register "paypal-secure-update.xyz". It has     │
│     NO connection to the real PayPal company.                                │
│                                                                              │
├──────────────────────────────────────────────────────────────────────────────┤
│  🟠 2. High-Pressure / Panic Language                                        │
│     Words found: "Your account is SUSPENDED - Act within 24 hours"           │
│                                                                              │
│     Why this is dangerous:                                                   │
│     Scammers use fake deadlines and threats to make you feel panicked so     │
│     you rush into clicking before verifying.                                 │
│                                                                              │
├──────────────────────────────────────────────────────────────────────────────┤
│  🟠 3. Password / Login Form Request                                         │
│     Elements found: Email and Password input boxes                           │
│                                                                              │
│     Why this is dangerous:                                                   │
│     Entering your credentials here will send your actual password directly   │
│     to the attacker.                                                         │
│                                                                              │
└──────────────────────────────────────────────────────────────────────────────┘
```

---

### 4.6 Screen 6: Recommended Actions & Contingency Guidance

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│  RECOMMENDED ACTIONS (What You Should Do Now)                                │
├──────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│  [ 🚫 Step 1: DO NOT click the link or scan any QR code in this message. ]   │
│                                                                              │
│  [ 🚫 Step 2: DO NOT enter your username, password, or credit card. ]        │
│                                                                              │
│  [ 🌐 Step 3: Check your account safely:                                     │
│       Open a fresh browser window, type the official address                 │
│       (e.g., "paypal.com") directly, and sign in there.                      │
│       If there is a real issue, you will see a message in your inbox. ]      │
│                                                                              │
│  [ 🗑️ Step 4: Delete the message or mark it as Phishing / Junk. ]            │
│                                                                              │
├──────────────────────────────────────────────────────────────────────────────┤
│  ▼ What if I ALREADY clicked the link or gave my password? (Click to expand) │
│                                                                              │
│     1. Open your real account immediately from a different browser or phone. │
│     2. Change your password immediately.                                     │
│     3. If you reuse this password on other websites, change them as well.    │
│     4. Contact your bank immediately if you entered debit/credit card info.  │
│     5. Turn on Two-Factor Authentication (2FA) for added protection.         │
│                                                                              │
└──────────────────────────────────────────────────────────────────────────────┘
```

---

### 4.7 Screen 7: User Feedback & Usability Rating Modal

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│  Was this scan helpful?                                                      │
│  [ 👍 Helpful ]      [ 👎 Inaccurate / Unhelpful ]                           │
│                                                                              │
│  Help us improve:                                                            │
│  How easy was this result to understand?                                     │
│  ( ) 1 - Very Hard   ( ) 2 - Hard   ( ) 3 - Neutral   ( ) 4 - Easy   ( ) 5 - Very Easy│
│  How accurate was this result?                                               │
│  ( ) 1    ( ) 2    ( ) 3    ( ) 4    ( ) 5                                   │
│                                                                              │
│  Optional comments:                                                          │
│  [________________________________________________________________________]  │
│                                                                              │
│  [ Submit Feedback ]                                                         │
└──────────────────────────────────────────────────────────────────────────────┘
```

---

## 5. Functional UI Requirements & Responsive Breakpoints

### 5.1 Responsive Layout Breakpoints

```
[ Mobile: 320px - 767px ]     [ Tablet: 768px - 1023px ]     [ Desktop: 1024px - 1920px+ ]
┌─────────────────────────┐   ┌───────────────────────────┐  ┌───────────────────────────┐
│ • Stacked single-column │   │ • 2-column hybrid layout  │  │ • Full side-by-side view  │
│ • Floating action bar   │   │ • Collapsible inspection  │  │ • Persistent inspector    │
│ • Pinch-to-zoom canvas  │   │ • Card accordion view     │  │ • Expanded finding cards  │
└─────────────────────────┘   └───────────────────────────┘  └───────────────────────────┘
```

| Breakpoint | Target Devices | Layout Specifications |
| :--- | :--- | :--- |
| **Mobile (`< 768px`)** | iPhone, Android phones | Vertical stack: Verdict Banner $\rightarrow$ Swipeable Bounding Box Carousel $\rightarrow$ Findings Cards $\rightarrow$ Action Checklist. Bounding boxes open bottom drawer modal on tap. |
| **Tablet (`768px - 1023px`)** | iPads, Android tablets | Two-column collapsible grid. Top: Verdict Banner. Left: Interactive canvas ($50\%$ width). Right: Finding list ($50\%$ width). |
| **Desktop (`$\ge 1024px$`)** | Laptops, external monitors | Wide split-screen view. Left side: Sticky Pan-and-Zoom Canvas ($55\%$ width). Right side: Scrollable Findings & Actions Inspector ($45\%$ width). |

### 5.2 Touch Targets & Ergonomics
- All interactive buttons, tabs, and bounding box hotspots MUST have a minimum tap target of $48 \times 48$ CSS pixels.
- On mobile devices, key action buttons (e.g., *"What to do now"*, *"New Scan"*) are pinned to a fixed bottom floating action bar within thumb reach.

---

## 6. Accessibility & Inclusivity (WCAG 2.1 Level AA)

1. **Color Independence:** Color is NEVER used as the sole conveyor of risk. Every severity level is reinforced with an explicit text label and distinctive iconography:
   - Critical: Red color + `🔴` filled dot + `"CRITICAL RISK"` text label.
   - High: Orange color + `🟠` dot + `"HIGH RISK"` text label.
   - Medium: Yellow/Amber color + `⚠` warning triangle + `"MEDIUM RISK"` text label.
   - Low: Green color + `🟢` dot + `"FEW SCAM INDICATORS DETECTED"` text label.
2. **Contrast Standards:** All text maintains a minimum contrast ratio of $4.5:1$ against backgrounds (Large headings exceed $7.0:1$).
3. **Keyboard Accessibility:** The entire application is fully navigable without a mouse:
   - `Tab` / `Shift+Tab`: Move sequentially between upload button, bounding boxes, finding cards, and action checklist.
   - `Enter` / `Space`: Activate buttons and expand accordion items.
   - `Escape`: Close the help window; focus returns to the button that opened it.
   - Visible focus outline: 3px solid `#2563EB` with 2px offset on all focused elements.
4. **Screen Reader Optimization:** ARIA landmark regions (`role="main"`, `role="region"`, `role="alert"`) are strictly defined. Dynamic score changes and progress updates utilize `aria-live="polite"`.
