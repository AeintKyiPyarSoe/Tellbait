# Changelog

## 1.6.0 (January 2027)

### New name: ScamLens is now Tellbait
- Other products are also called ScamLens, so the program has a new name. The checks and the results are the same as in 1.5.0.
- The files are now `Tellbait.exe`, `Tellbait-phone.apk` and `Tellbait.apk`.
- **On Android, Tellbait is a new app.** It does not replace ScamLens, so uninstall ScamLens yourself. Nothing is lost, because the app saves nothing.
- The settings start with `TELLBAIT_` instead of `SCAMLENS_`, for example `TELLBAIT_UNSHORTEN`.
- The project moved to `github.com/AeintKyiPyarSoe/Tellbait`. Links to the old address no longer work.

## 1.5.0 (January 2027)

### New: checks learned from e-mail spam
- **Who sent it:** ScamLens reports a sender address whose ending does not exist, such as `.bdb`, a sender that calls itself "Trusted Sender", your own name or another company's address used as the sender's name, and a brand name with a stranger's address. Smaller signs are long numbers in the address, different "From" and "Sent by" sites, a greeting by e-mail address, a warning such as "Payment_Declined" as the sender's name, and the spam warning of your mail app.
- **Fake cloud-storage notices:** "your photos will be deleted", "storage 49 of 50 GB", "we couldn't renew your subscription" and "review billing" together are rated High or Critical. One of them alone stays Low, because genuine services send such notices too.
- **Hidden identity:** a message signed by a general word such as "© Cloud Storage" instead of a company, and words with letters replaced by look-alikes so that spam filters cannot read them. ScamLens now reads such words.
- **Fake virus alerts** that want you to call or click.
- New advice for these scams in English and Thai.

### Fixed: false alarms
- Genuine country sites such as `google.co.th`, `amazon.co.jp` and `shopee.sg`, and short addresses such as `youtu.be` and `aka.ms`, were reported as imitations.
- "Never share your OTP with anyone" (also in Thai) was rated as a request for the code.
- A real notice shown with "To: ...@gmail.com" was called a fake notice from a free e-mail address.
- "To cancel, call ..." in a reminder, and a normal invoice with "payment within 30 days", were rated as a fake invoice.

### Fixed: missed scams
- Full-mailbox notices, small "shipping fee" lures, "send crypto, get double back", job offers that move to WhatsApp, and "suspicious order, call us" messages were rated too low.

### Changed
- 117 new tests (374 in total). The Android app is compared with the PC version on 64 messages.

## 1.4.0 (January 2027)

### New: ScamLens for Android
- Share a screenshot or a message from any app to ScamLens, or choose a picture, or paste text. The app shows the score, the marked places in the picture, the reasons and what to do.
- It runs the same engine as the PC version. 49 test messages and the 6 demo screenshots get the same score and findings on both.
- It works without internet and asks for no permissions. It saves nothing on the phone.
- It needs Android 7 or newer. See [android/README.md](android/README.md) for how it is built and how it differs.
- Added after the release: `ScamLens-phone.apk`, a file of half the size for 64-bit phones. It also installs on a Xiaomi phone that refused `ScamLens.apk` with "There was a problem parsing the package".

### Changed
- GitHub also builds the Android app and tests it on emulators.
- 9 new tests (257 in total), plus 5 that run on the phone.

## 1.3.4 (December 2026)

### Fixed
- A link directly after a word such as "password:" or "PIN:" was hidden as if it were the password, so it was never checked. "Confirm your password: (scam link)" could score Low; it is now rated like any other scam link. Secrets inside such a link are still masked.

### Changed
- The documents describe the behaviour added in 1.3.3 and name the Linux requirement.
- 10 new tests (248 in total).

## 1.3.3 (December 2026)

### Fixed: wrong or missing results
- Phone photos that are stored sideways could not be read, so a clear scam could score 0. They are now turned upright before the check.
- Links that are broken on purpose, such as `hxxps://example[.]xyz`, were ignored in messages and screenshots.
- A page on Google Sites, where anyone can publish, was trusted as an official Google address and lowered the score. It is now treated like other free hosting.
- A shared form or document (Google Docs and Forms, Microsoft Forms) no longer lowers the score, and a request for a password or payment there is reported.
- "Confirm your password" and "verify your password" were not recognised as requests for a password.
- A database from an older version kept its old list of official websites, so a newly added official address could be reported as an imitation.
- 16-bit grey pictures turned completely white.

### Fixed: privacy
- One-time codes written in two halves ("123-456", "482 913") were stored fully or partly unmasked.
- Values after `passwd` and after the Spanish, French, German, Chinese and Japanese words for "password" were stored unmasked.

### Fixed: errors
- The annotated picture was missing when ScamLens was in a folder with Thai or other non-English letters in its name.
- Choosing the same file again after a failed scan did nothing.

### Changed
- The automatic check now runs after every code change, and also on Python 3.12 and on Linux.
- The README names the QR code library that Linux needs (`libzbar0`). Without it, some QR codes were missed.
- 27 new tests (238 in total).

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
