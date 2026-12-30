# Changelog

## 1.3.2 (December 2026)

### Fixed
- The built-in malicious-domain list stopped working 60 days after the first start. It is now renewed at every start, which also updates entries saved by an older version.

## 1.3.1 (December 2026)

### Added
- MIT License, third-party notices, security policy and contributing guide.
- README reorganised for new users, with a screenshot.
- `ScamLens.exe` now contains the licence texts, and is built and checked automatically on Windows.

### Fixed
- `pip install -r requirements.txt` failed on Linux and macOS because the Windows-only `winocr` package was always required.
- The built-in demonstration domain list named real threat-feed providers as its source. The entries are invented and now say so.
- One test needed internet access and another needed a Windows font. The suite now runs offline and on Linux.
- The acceptance document listed formal sign-offs for targets that were never measured. It now shows what has and has not been verified.

## 1.3.0 (December 2026)

### Fixed: errors
- The app did not start on Python 3.12, because newer RapidOCR releases changed their internals.
- `GET /api/v1/scan/{id}/image` declared its options in a way that newer FastAPI releases reject at start-up.
- OCR could fail without a message when many scans ran at once. Scans now take turns using the OCR engine.
- Some long pasted texts took up to 35 seconds. The slowest of the same cases now takes 2.5 seconds.
- An invalid number in `SCAMLENS_SCAN_TTL_HOURS` stopped the app from starting. The default is now used.
- The launcher could mistake another program's server for ScamLens, choose a port that was already in use, or open the browser before the app was ready.

### Fixed: privacy
- One-time codes placed before their label ("482913 is your code"), Thai password and OTP labels, and codes inside links were stored unmasked.
- Web pages of other programs on the same computer (another port) could send requests to ScamLens.

### Fixed: wrong or missing results
- `applebees.com` and similar ordinary names were reported as imitations of a brand.
- "payment.In case" (missing space) was read as a web address.
- QR codes: upper-case links, `SMSTO:` and other action codes were missed, and the OpenCV fallback read only one code.
- A parcel fee was described as a loan or tax refund. Risky results could carry the label "General / Low Risk".
- Link findings had no frame on the screenshot, and numbers on the image did not match the finding cards.
- A pasted paragraph was judged as one line. It is now split into sentences.
- Images with no readable text looked like an ordinary low-risk result. They now show a notice.

### Fixed: interface
- Zooming cut off the edge of the screenshot. It can now be moved and reaches 5x.
- The two Thai demo screenshots had no button.
- The accuracy rating was a copy of the clarity rating. It is now its own question.
- Keyboard use: upload area, frames on the screenshot and the help window.

### Added
- 39 regression tests (210 in total).
- `ScamLens.exe` no longer bundles unrelated packages and starts a little faster.

## 1.2.0 (November 2026)
- Rewritten scam-wording rules, link analysis and security controls. See Section 8 of the [requirements specification](docs/requirements_specification.md).
