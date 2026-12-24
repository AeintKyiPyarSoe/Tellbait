# Scam Detection Software Using Computer Vision

> **As-built note (v1.3, December 2026):** this document records the design-thinking process (empathy, ideation, prototyping ideas). Tools named here as options (YOLO, Tesseract, EasyOCR, PaddleOCR, Google Safe Browsing, VirusTotal) and sample figures such as "Risk Score: 91%" are ideation material, not a description of the delivered software. The delivered system uses RapidOCR (ONNX), OpenCV contour analysis, rule-based multilingual text analysis and a local threat list, and reports an integer score from 0 to 100. See Section 8 of `requirements_specification.md` for what was actually built.

## Design Thinking Process

## 1. Project Overview

### Project Title
**Scam Detection System Using Computer Vision**

### Project Purpose
The purpose of this project is to develop a scam and phishing detection system that allows users to upload screenshots of emails, messages, websites, links, or QR codes.

The system will analyze the screenshot and determine whether it contains possible scam or phishing indicators.

The system is mainly designed for people who have limited cybersecurity knowledge and may find it difficult to identify suspicious emails, messages, or websites.

The system can combine:

- Computer Vision
- Optical Character Recognition (OCR)
- Natural Language Processing (NLP)
- URL Analysis
- Brand Impersonation Detection
- QR Code Detection
- Cybersecurity Rules
- Machine Learning

### Basic System Flow

```text
Screenshot
    ↓
Computer Vision Analysis
    ↓
OCR Text Extraction
    ↓
URL / QR Code Extraction
    ↓
Text and Scam Pattern Analysis
    ↓
Brand Impersonation Detection
    ↓
Risk Calculation
    ↓
Scam Risk Result
    ↓
Explanation and Recommended Action
```

---

# 2. EMPATHIZE

The Empathize stage focuses on understanding the users, their problems, behaviors, and difficulties when dealing with suspicious digital content.

## Target Users

The main target users include:

- People with limited cybersecurity knowledge
- University students
- Elderly users
- Online shoppers
- Social media users
- Small business employees
- People who frequently receive emails and SMS messages
- People who use online banking and digital payment services

## User Problem

Many users receive messages such as:

```text
Your bank account has been suspended.

Verify your account immediately:

https://secure-bank-verification.xyz
```

A cybersecurity professional may immediately recognize several warning signs.

However, an ordinary user may only notice:

- Bank logo
- Professional-looking design
- Urgent message
- Verification button

The user may not understand technical indicators such as:

- Suspicious domain names
- Fake URLs
- Domain impersonation
- Homoglyph attacks
- Credential harvesting
- QR phishing
- Social engineering techniques

Therefore, users need a simple method to check suspicious content.

Instead of requiring cybersecurity knowledge, the system allows the user to:

```text
Take Screenshot
      ↓
Upload Screenshot
      ↓
Receive Scam Analysis
```

---

## User Research

Interviews or surveys can be conducted with approximately **5-15 users**.

Example questions include:

1. Have you ever received an email or message that you thought might be a scam?
2. How did you decide whether the message was legitimate?
3. What makes you suspicious about an email or message?
4. Do you normally check links before clicking them?
5. Have you ever searched online to determine whether a message was a scam?
6. Would you use a tool that analyzes screenshots for scams?
7. What information would you expect the system to provide?
8. Would you prefer a risk percentage or simple Scam/Safe result?
9. Would you want the system to explain why something was suspicious?
10. What would make you trust the system?

---

## User Observation

Users can be shown different screenshots containing legitimate and phishing messages.

Example:

```text
Netflix

Your subscription has expired.

Update your payment immediately:

netflix-payment-update.xyz
```

Users can then be asked:

> Would you click this link? Why or why not?

Different users may notice different things.

For example:

Some users may notice:

- Strange URL
- Grammar mistakes
- Urgent wording

Other users may mainly notice:

- Netflix logo
- Familiar colors
- Professional-looking interface

This helps identify which scam indicators users commonly miss.

---

## Empathy Map

| Category | Example |
|---|---|
| Says | "It looks like my bank." |
| Thinks | "What if my account really gets blocked?" |
| Does | Clicks the link or searches online |
| Feels | Worried, confused, rushed |
| Pain | Cannot recognize technical scam indicators |
| Need | Fast and understandable scam verification |

---

## Important User Insight

A major weakness exploited by scammers is **urgency**.

Examples include:

```text
Act immediately.

Your account will be suspended.

Payment required within 24 hours.

Unauthorized login detected.

Verify your identity now.
```

The system should therefore analyze both technical indicators and social engineering techniques.

---

# 3. DEFINE

The Define stage converts information from user research into a clear problem that the project will solve.

## Problem Statement

People with limited cybersecurity knowledge may struggle to determine whether emails, messages, websites, and links are scams because phishing attacks increasingly imitate trusted companies and use psychological manipulation.

Users need a simple method to analyze suspicious digital content without requiring advanced cybersecurity knowledge.

---

## User Need Statement

Users need a simple system where they can upload a screenshot and receive an understandable explanation about whether the content contains phishing or scam indicators.

---

## Point of View Statement

A non-technical internet user needs a quick and easy way to verify suspicious emails, messages, and websites because identifying phishing attacks normally requires knowledge about domains, URLs, cybersecurity indicators, and social engineering techniques.

---

## How Might We Question

### Main Question

> **How might we help non-technical users identify phishing and cyber scams from screenshots before they interact with malicious content?**

### Supporting Questions

- How might we detect suspicious visual elements?
- How might we identify suspicious URLs?
- How might we recognize fake login pages?
- How might we detect brand impersonation?
- How might we detect scam-related language?
- How might we recognize urgency and fear techniques?
- How might we explain cybersecurity risks in simple language?
- How might we prevent users from blindly trusting the system?

---

# 4. IDEATE

The Ideate stage focuses on generating possible solutions.

## Idea 1: Screenshot Scam Detection

Users upload a screenshot.

The system analyzes the image and generates a scam risk result.

Example:

```text
SCAM ANALYSIS

Risk Level: HIGH
Risk Score: 91%

Detected Indicators:

🔴 Suspicious URL
paypal-security-login.xyz

🔴 Urgency Language
"Verify immediately or your account will be locked."

🟠 Credential Request
The page requests a password.

🟠 Brand Impersonation
The page appears to imitate PayPal.

Recommended Action:

Do not click the link.

Visit the official PayPal website manually.
```

---

# 5. COMPUTER VISION FEATURES

Computer vision is an important part of the project because phishing attacks often rely on visual imitation.

## 5.1 OCR

Optical Character Recognition can extract text from screenshots.

Possible technologies include:

- Tesseract OCR
- EasyOCR
- PaddleOCR
- Google Vision OCR

Example screenshot text:

```text
Your bank account will be suspended.

Verify your account:

bank-login-secure.xyz
```

OCR output:

```text
Your bank account will be suspended.
Verify your account:
bank-login-secure.xyz
```

The extracted text can then be analyzed by the scam detection system.

---

## 5.2 Object Detection

Computer vision models can identify important elements inside screenshots.

Possible detected objects include:

- Brand logos
- Login forms
- Password fields
- Email sender fields
- QR codes
- URLs
- Warning messages
- Payment buttons
- Banking interfaces

Possible computer vision technologies include:

- YOLO
- Faster R-CNN
- Detectron2

Possible object classes:

```text
brand_logo
login_form
password_field
qr_code
url
payment_request
warning_message
email_sender
```

---

## 5.3 Brand Impersonation Detection

Scammers frequently copy the appearance of legitimate companies.

The system could detect company logos and compare them with the domain displayed in the message.

Example:

```text
Detected Brand:
Microsoft

Detected Domain:
microsoft-security-login.xyz

Expected Official Domain:
microsoft.com
```

Result:

```text
⚠ Possible Brand Impersonation

The page uses Microsoft branding but the detected
domain does not belong to Microsoft.
```

This feature can help detect phishing pages that visually imitate trusted organizations.

---

## 5.4 QR Code Detection

Some phishing attacks use QR codes instead of visible links.

The system can:

```text
Screenshot
    ↓
Detect QR Code
    ↓
Decode QR Code
    ↓
Extract URL
    ↓
Analyze URL
```

Example:

```text
QR Code Detected

Destination:

https://secure-bank-login.xyz

Risk:

HIGH
```

---

# 6. NATURAL LANGUAGE PROCESSING

After OCR extracts the text, NLP can identify common scam and social engineering patterns.

## Urgency Language

Examples:

```text
Act now
Immediately
Within 24 hours
Final warning
Account suspended
Verify now
```

---

## Fear-Based Language

Examples:

```text
Account compromised
Unauthorized transaction
Security breach
Account blocked
Suspicious login detected
```

---

## Reward Scams

Examples:

```text
Congratulations
You won
Claim your prize
Free reward
Special offer
```

---

## Credential Requests

Examples:

```text
Enter your password
Verify your account
Enter your PIN
Confirm your identity
Login immediately
```

---

## Financial Requests

Examples:

```text
Transfer money
Pay a fee
Send cryptocurrency
Purchase gift cards
Pay immediately
```

---

# 7. SCAM CLASSIFICATION

The NLP model could classify messages into different categories.

Possible categories include:

```text
Legitimate

Phishing

Financial Scam

Brand Impersonation

Prize Scam

Delivery Scam

Investment Scam

Account Verification Scam

Credential Theft
```

---

# 8. URL ANALYSIS

URLs detected through OCR or QR codes can be analyzed.

Possible URL characteristics include:

- Domain length
- Number of subdomains
- Suspicious keywords
- IP-address-based URLs
- HTTP versus HTTPS
- Homoglyph characters
- URL shortening
- Brand and domain mismatch
- Domain age
- Domain reputation
- Suspicious top-level domains

Example:

```text
Detected URL:

https://paypal.secure-account-login.xyz
```

The system could identify:

```text
Brand Keyword: PayPal

Actual Domain:
secure-account-login.xyz

Result:
Possible PayPal impersonation
```

---

# 9. THREAT INTELLIGENCE

Future versions could check URLs against cybersecurity services such as:

- Google Safe Browsing
- VirusTotal
- PhishTank
- URLhaus

These services could provide additional evidence about whether a URL has previously been associated with phishing or malware.

---

# 10. SCAM RISK ENGINE

The system should combine multiple indicators instead of relying on only one detection method.

Example architecture:

```text
                Screenshot
                    |
        ┌───────────┴───────────┐
        |                       |
Computer Vision                OCR
        |                       |
Logo Detection           Text Extraction
QR Detection                    |
UI Detection                    |
        |                       |
        └───────────┬───────────┘
                    |
               NLP Analysis
                    |
               URL Analysis
                    |
          Brand Verification
                    |
             Risk Engine
                    |
             Scam Result
```

---

## Example Risk Indicators

| Indicator | Example Weight |
|---|---:|
| Suspicious URL | +30 |
| Brand mismatch | +25 |
| Credential request | +20 |
| Urgency language | +15 |
| Suspicious QR code | +25 |
| Financial request | +20 |
| Threat language | +10 |

Example:

```text
Suspicious URL       +30
Brand mismatch       +25
Urgency              +15
Password request     +20

Total Risk Score     90/100
```

---

## Risk Levels

| Score | Risk |
|---:|---|
| 0-25 | Low |
| 26-50 | Medium |
| 51-75 | High |
| 76-100 | Critical |

The system should avoid saying:

```text
This message is completely safe.
```

Instead, it should say:

```text
Few scam indicators were detected.

Always verify the sender before providing
passwords, financial information, or personal data.
```

---

# 11. EXPLAINABLE AI

The project should not only classify content as scam or legitimate.

It should explain **why** something was flagged.

Example:

```text
Why was this message flagged?

1. The domain does not match the company shown.

2. The message uses urgent language.

3. The website requests login credentials.

4. The URL contains suspicious words.

5. The page visually imitates a known brand.
```

This makes the system more transparent and also teaches users about phishing techniques.

---

# 12. PROTOTYPE

The Prototype stage creates a small working version of the system.

## Minimum Viable Product

The first version should support:

- Screenshot upload
- PNG and JPG images
- OCR text extraction
- URL detection
- Basic phishing keyword detection
- Basic URL analysis
- Risk score
- Risk explanation
- Recommended actions

---

## Prototype User Interface

### Upload Screen

```text
┌──────────────────────────────────────┐
│          SCAM DETECTOR               │
├──────────────────────────────────────┤
│                                      │
│ Upload a suspicious screenshot       │
│                                      │
│        [ Upload Screenshot ]         │
│                                      │
│ Supported Content:                   │
│                                      │
│ Email                                │
│ SMS                                  │
│ Social Media                         │
│ Website                              │
│ QR Code                              │
│                                      │
└──────────────────────────────────────┘
```

---

## Analysis Screen

```text
┌──────────────────────────────────────┐
│           SCAM ANALYSIS              │
├──────────────────────────────────────┤
│                                      │
│ 🔴 HIGH RISK                         │
│                                      │
│ Risk Score: 86%                      │
│                                      │
│ Detected Indicators                  │
│                                      │
│ ⚠ Suspicious URL                    │
│ secure-paypal-login.xyz              │
│                                      │
│ ⚠ Urgency Language                  │
│ "Verify immediately"                 │
│                                      │
│ ⚠ Credential Request                │
│ Password input detected              │
│                                      │
│ ⚠ Brand Impersonation               │
│ PayPal logo detected                 │
│ Domain does not match PayPal         │
│                                      │
├──────────────────────────────────────┤
│ Recommended Action                   │
│                                      │
│ Do not click the link.               │
│                                      │
│ Visit the official website directly. │
└──────────────────────────────────────┘
```

---

# 13. VISUAL HIGHLIGHTING

A future version could highlight suspicious sections directly on the screenshot.

Example:

```text
┌─────────────────────────────────────┐
│ PayPal                              │
│                                     │
│ [!] Your account has been LOCKED    │
│                                     │
│ Verify immediately                  │
│                                     │
│ [!] paypal-security-login.xyz       │
│                                     │
│ Email:    [____________]             │
│ Password: [____________]             │
│                                     │
│         [Verify Account]             │
└─────────────────────────────────────┘
```

The system could use bounding boxes to identify:

```text
Urgency Language

Suspicious URL

Login Form

Password Field

Brand Logo
```

This allows users to visually understand which parts of the screenshot are suspicious.

---

# 14. TEST

The Test stage evaluates the system with real users.

Users can be given different screenshots.

Examples include:

1. Legitimate Google security email
2. Fake Google login email
3. Delivery phishing scam
4. Fake banking login page
5. Investment scam
6. Prize scam
7. QR phishing attack
8. Social media impersonation message

Users interact with the scam detection system and provide feedback.

---

## Testing Metrics

| Metric | Purpose |
|---|---|
| Detection Accuracy | Determine whether scams are correctly identified |
| False Positive Rate | Measure legitimate messages incorrectly flagged |
| False Negative Rate | Measure scams incorrectly considered low risk |
| Usability | Determine how easy the application is to use |
| User Understanding | Check whether explanations are understandable |
| User Trust | Determine whether users understand and trust the results |
| Analysis Speed | Measure how quickly results appear |

---

# 15. USER SURVEY

A 5-point Likert scale can be used.

```text
1 = Strongly Disagree
2 = Disagree
3 = Neutral
4 = Agree
5 = Strongly Agree
```

Example questions:

1. The scam detection system was easy to use.
2. The scam risk result was easy to understand.
3. The system clearly explained why the screenshot was suspicious.
4. Highlighting suspicious elements helped me understand the scam.
5. The recommended actions were useful.
6. I would use this system before interacting with a suspicious message.
7. The system increased my understanding of phishing indicators.

---

# 16. ITERATE

After testing, improvements should be made based on user feedback.

Example problem:

```text
Domain reputation: suspicious
```

Users may not understand the meaning.

The message could be changed to:

```text
⚠ Suspicious Website Address

The website address does not appear to belong
to the company shown in the message.
```

---

Another possible problem:

Users may interpret:

```text
LOW RISK
```

as meaning:

```text
COMPLETELY SAFE
```

A safer result would be:

```text
🟢 Few Scam Indicators Detected

The system did not detect strong phishing indicators.

However, verify the sender before providing
passwords, payment information, or personal data.
```

---

# 17. COMPLETE DESIGN THINKING PROCESS

```text
EMPATHIZE
│
│ Understand how users experience scams
│ and what phishing indicators they commonly miss.
│
▼
DEFINE
│
│ Users have difficulty identifying scams because
│ they lack cybersecurity knowledge.
│
▼
IDEATE
│
│ Develop a screenshot-based scam detection system
│ using:
│
│ • Computer Vision
│ • OCR
│ • NLP
│ • URL Analysis
│ • Brand Detection
│ • QR Code Detection
│
▼
PROTOTYPE
│
│ User uploads screenshot
│
│        ↓
│
│ Extract visual information
│
│        ↓
│
│ Extract text
│
│        ↓
│
│ Analyze language and URLs
│
│        ↓
│
│ Detect scam indicators
│
│        ↓
│
│ Generate risk score
│
│        ↓
│
│ Explain detected risks
│
▼
TEST
│
│ Evaluate:
│
│ • Accuracy
│ • Usability
│ • User understanding
│ • Trust
│ • False positives
│ • False negatives
│
▼
ITERATE
│
│ Improve:
│
│ • Models
│ • User interface
│ • Explanations
│ • Detection rules
│ • Risk calculation
│
└──────────────► Repeat
```

---

# 18. Project Objective

> **To design and develop an explainable AI-based scam detection system that uses computer vision, OCR, natural language processing, and cybersecurity analysis to identify phishing and cyber scam indicators from screenshots and provide understandable risk explanations and recommended actions to non-technical users.**

---

# 19. Possible Research Focus

The project can also be developed as a computer vision research project.

Possible research directions include:

### Visual Brand Impersonation Detection

Detect whether scammers are copying the appearance, logo, colors, or user interface of legitimate organizations.

### Fake Login Page Detection

Train a computer vision model to distinguish legitimate login interfaces from phishing login pages.

### Multimodal Phishing Detection

Combine:

```text
Screenshot Visual Features
        +
OCR Text
        +
URL Features
        +
Brand Information
        ↓
Machine Learning Model
        ↓
Phishing Risk Prediction
```

### Phishing UI Similarity Detection

Compare suspicious screenshots with legitimate websites to determine whether the interface is being imitated.

### Explainable Scam Detection

Research methods for showing users which visual and textual elements caused the system to classify content as suspicious.

---

# 20. Expected Outcome

The final system should allow a user to:

1. Upload a screenshot.
2. Automatically extract text and URLs.
3. Detect logos, login forms, QR codes, and other important visual elements.
4. Analyze social engineering language.
5. Identify suspicious URLs.
6. Detect possible brand impersonation.
7. Calculate a scam risk level.
8. Highlight suspicious areas.
9. Explain why the content was flagged.
10. Recommend safe actions to the user.

The final goal is not only to detect scams, but also to help users understand **why the content may be dangerous before they interact with it**.