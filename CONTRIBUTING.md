# Contributing to Tellbait

Bug reports, missed scams, false alarms and code are all welcome.

## Reporting a missed scam or a false alarm

Open an issue with:

- the message text, with names, phone numbers, account numbers and codes removed
- the score and tier Tellbait gave, and what you expected
- the language of the message
- the Tellbait version

Break scam links so nobody opens them by accident, for example `hxxps://example[.]xyz`.

## Setting up

```
git clone https://github.com/AeintKyiPyarSoe/Tellbait.git
cd Tellbait
python -m venv .venv
.venv\Scripts\activate          # Windows
source .venv/bin/activate       # Linux
pip install -r requirements.txt
python -m pytest tests/ -v
```

On Linux, also run `sudo apt install libzbar0` first. It is needed to read all QR codes.

## Changing the code

1. Create a branch from `main`.
2. Add a test for the behaviour you change. For a detection rule, add one scam message that must be caught and one similar legitimate message that must stay Low.
3. Run the whole test suite. GitHub runs it again on Windows and Linux when you push.
4. If a detection rule changed, run `python android/tools/expected_results.py`, so the Android app is compared with the new results.
5. Add a line to [CHANGELOG.md](CHANGELOG.md) and update the README if something visible changed.
6. Open a pull request that explains the problem and the change.

## Rules the project keeps

- **Never say a message is safe.** A low score means few known indicators were found.
- **Every finding needs a plain-language reason** that a non-technical person can follow.
- **Scanned content stays on the computer.** Link destinations are never opened, and new network requests need a strong reason and an off switch.
- **Mask personal data before it is stored or returned.**
- **Keep regular expressions bounded**, so a long pasted text cannot freeze the app.
- Test data must be invented. Do not commit real messages or real personal data.

By contributing, you agree that your work is released under the [MIT License](LICENSE).
