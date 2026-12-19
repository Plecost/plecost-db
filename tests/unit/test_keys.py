import base64
import hashlib
from pathlib import Path

KEYS = Path(__file__).resolve().parents[2] / "keys"


def test_public_key_files_match_their_key_id() -> None:
    files = sorted(KEYS.glob("index-signing-*.pub"))
    assert files
    for f in files:
        raw = base64.b64decode(f.read_text().strip(), validate=True)
        assert len(raw) == 32
        assert f.stem == "index-signing-" + hashlib.sha256(raw).hexdigest()[:16]


def test_production_key_is_present() -> None:
    f = KEYS / "index-signing-5a9779cc026d0460.pub"
    assert f.read_text() == "OGsa+NbV4HiWNbmbk8Jj8CxYyBTp6SjkPWfqW5odcNQ=\n"
