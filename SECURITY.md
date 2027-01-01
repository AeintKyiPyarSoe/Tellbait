# Security Policy

## Supported version

Only the latest release and the `main` branch receive fixes.

## Reporting a vulnerability

Please do not post the details of a vulnerability in a public issue.

1. Open the **Security** tab of this repository and choose **Report a vulnerability**.
2. If that button is not available, open an issue that says only that you have a security report, without any details, and wait for a reply.

Include the version, the steps to reproduce the problem, and what an attacker could do with it. Never attach real private messages, passwords or card numbers.

This is a personal project maintained in spare time, so there is no guaranteed response time.

## Known by design

- ScamLens has no login and is meant to run on `127.0.0.1` only.
- On a PC, the local database and temporary screenshots are not encrypted.
- The Android app uses Python 3.10 and OpenCV 4.5.1, which no longer receive fixes. It has no internet permission.

The [Security and privacy](README.md#security-and-privacy) section of the README describes the protections and their limits.

## Missed scams and false alarms

A scam that scores Low, or a normal message that scores High, is a detection problem and not a vulnerability. Please open a normal issue with the personal details removed.
