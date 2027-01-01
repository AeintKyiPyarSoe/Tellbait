"""
Results the Android app must reproduce: the phone has to rate a message exactly like the PC version.

  python android/tools/expected_results.py           writes the file used by the Android tests
  python android/tools/expected_results.py --check   fails when that file is out of date
"""

import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TARGET = ROOT / "android/app/src/androidTest/assets/expected_results.json"
sys.path[:0] = [str(ROOT), str(ROOT / "android/app/src/main/python")]


def summary(result):
    risk = result["risk_assessment"]
    return {
        "score": risk["composite_risk_score"],
        "tier": risk["severity_tier"],
        "findings": [i["indicator_code"] for i in risk["indicators"]],
        "domains": [u["root_domain"] for u in result["detected_urls"]],
    }


def main():
    import scamlens_android as app

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        app.start(folder)
        from tests.test_detection_accuracy import LEGIT, SCAMS

        texts = [*SCAMS, *LEGIT, "Confirm your password: https://paypal-check.xyz/login", "密码：mao123"]
        expected = {
            "texts": [{"text": t, **summary(json.loads(app.scan_text(t)))} for t in texts],
            "images": [
                {"file": p.name, **summary(json.loads(app.scan_image(p.read_bytes())[0]))}
                for p in sorted((ROOT / "samples/images").glob("*.png"))
            ],
        }
        leftovers = [p for p in Path(folder).rglob("*") if p.is_file()]
        if leftovers:
            raise SystemExit(f"A scan left files behind: {leftovers}")

    content = json.dumps(expected, ensure_ascii=False, indent=1) + "\n"
    if "--check" not in sys.argv:
        TARGET.write_text(content, "utf-8", newline="\n")
    elif TARGET.read_text("utf-8") != content:
        raise SystemExit("The results have changed. Run: python android/tools/expected_results.py")


if __name__ == "__main__":
    main()
