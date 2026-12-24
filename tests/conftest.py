"""
Shared pytest configuration.

Tests run against a throw-away database and storage folder so they never touch (or leave scan
data in) the real application database, and they never make network requests.
These environment variables must be set before any `backend` module is imported.
"""

import os
import sys
import tempfile
from pathlib import Path

_TMP = Path(tempfile.mkdtemp(prefix="scamlens_tests_"))
os.environ["DATABASE_URL"] = "sqlite:///" + str(_TMP / "test.db").replace("\\", "/")
os.environ["SCAMLENS_STORAGE_DIR"] = str(_TMP / "storage")
os.environ["SCAMLENS_UNSHORTEN"] = "0"

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest  # noqa: E402


@pytest.fixture(scope="session", autouse=True)
def _prepare_environment():
    from backend.database.connection import init_db
    from backend.config import settings

    init_db()
    # The API tests scan the bundled demo screenshots; create them if this is a fresh checkout
    if not (settings.SAMPLES_DIR / "sample_paypal_phish.png").exists():
        from samples.generate_samples import generate_all_samples
        generate_all_samples()
    yield
