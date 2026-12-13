import io
import json
import tarfile
from pathlib import Path

import pytest

from scripts import release_sbom

LOCK = Path(__file__).resolve().parent.parent / "deploy" / "uptime" / "requirements.txt"
SHA = "58913a4" + "0" * 33


def release(tmp_path: Path, lock_text: str, version: str = "3.9.0") -> Path:
    path = tmp_path / "release.tar.gz"
    with tarfile.open(path, "w:gz") as tar:
        for name, data in [
            (release_sbom.LOCK_MEMBER, lock_text.encode()),
            (f"auth-{version}.dist-info/METADATA", b"Name: auth\n"),
        ]:
            info = tarfile.TarInfo(name)
            info.size, info.mtime = len(data), 1765600000
            tar.addfile(info, io.BytesIO(data))
    return path


def test_the_shipped_lock_pins_every_package_with_a_hash():
    pins = release_sbom.parse_lock(LOCK.read_text())
    assert len(pins) == 42
    assert ("psycopg-c", "3.3.6") in pins
    assert ("sqlalchemy", "2.0.54") in pins and ("sqlalchemy", "2.1.1") in pins
    assert all(len(h) >= 1 and all(len(x) == 64 for x in h) for h in pins.values())


def test_sbom_lists_the_installed_set_with_lock_hashes(tmp_path):
    pins = release_sbom.parse_lock(LOCK.read_text())
    installed = [["SQLAlchemy", "2.1.1"], ["psycopg_c", "3.3.6"], ["MarkupSafe", next(
        v for (n, v) in pins if n == "markupsafe")]]
    doc = release_sbom.bom(release(tmp_path, LOCK.read_text()), installed, SHA, "9329")
    names = [(c["name"], c["version"]) for c in doc["components"]]
    assert ("sqlalchemy", "2.1.1") in names and ("sqlalchemy", "2.0.54") not in names
    assert len(names) == 3
    psycopg_c = next(c for c in doc["components"] if c["name"] == "psycopg-c")
    assert psycopg_c["purl"] == "pkg:pypi/psycopg-c@3.3.6"
    assert {h["content"] for h in psycopg_c["hashes"]} == set(pins[("psycopg-c", "3.3.6")])
    meta = doc["metadata"]["component"]
    assert meta["version"] == "3.9.0"
    assert {"name": "rodmena:git_sha", "value": SHA} in meta["properties"]
    assert doc["dependencies"][0]["dependsOn"] == [c["bom-ref"] for c in doc["components"]]
    json.dumps(doc)


def test_an_installed_package_the_lock_does_not_pin_is_refused(tmp_path):
    with pytest.raises(release_sbom.Refused, match="flask==0.12 is installed but not pinned"):
        release_sbom.bom(release(tmp_path, LOCK.read_text()), [["Flask", "0.12"]], SHA, "1")


def test_a_pin_without_a_hash_is_refused():
    with pytest.raises(release_sbom.Refused, match="without a sha256"):
        release_sbom.parse_lock("flask==3.1.3\n")


def test_main_requires_a_full_commit_sha(tmp_path, monkeypatch):
    monkeypatch.setenv("CI_COMMIT", "58913a4")
    assert release_sbom.main(["a", "b", "c"]) == 2
