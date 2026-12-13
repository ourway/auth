import hashlib
import json
import os
import re
import sys
import tarfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

LOCK_MEMBER = "deploy/uptime/requirements.txt"
PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;\\]+)")
HASH = re.compile(r"--hash=sha256:([0-9a-f]{64})")
REPOSITORY = "https://codebase.rodmena.org/rodmena-limited/auth"


class Refused(Exception):
    pass


def normal(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_lock(text: str) -> dict:
    pins: dict = {}
    current = None
    for line in text.splitlines():
        match = PIN.match(line)
        if match:
            current = (normal(match.group(1)), match.group(2))
            pins[current] = []
        if current is not None:
            pins[current].extend(HASH.findall(line))
    empty = [f"{name}=={version}" for (name, version), hashes in pins.items() if not hashes]
    if empty:
        raise Refused(f"lock pins without a sha256: {empty}")
    return pins


def read_release(tar_path: Path) -> tuple:
    with tarfile.open(tar_path) as tar:
        lock = tar.extractfile(LOCK_MEMBER)
        if lock is None:
            raise Refused(f"{LOCK_MEMBER} is missing from the release")
        metadata = [m for m in tar.getmembers() if re.fullmatch(r"auth-[^/]+\.dist-info/METADATA", m.name)]
        if len(metadata) != 1:
            raise Refused(f"expected one auth dist-info METADATA, found {[m.name for m in metadata]}")
        version = metadata[0].name[len("auth-"):-len(".dist-info/METADATA")]
        built = max(m.mtime for m in tar.getmembers())
        lock_text = lock.read().decode()
    return lock_text, version, built


def components(pins: dict, installed: list) -> list:
    chosen = []
    for name, version in sorted({(normal(n), v) for n, v in installed}):
        hashes = pins.get((name, version))
        if hashes is None:
            raise Refused(f"{name}=={version} is installed but not pinned in {LOCK_MEMBER}")
        purl = f"pkg:pypi/{name}@{version}"
        chosen.append({
            "type": "library", "bom-ref": purl, "name": name, "version": version, "purl": purl,
            "hashes": [{"alg": "SHA-256", "content": h} for h in sorted(set(hashes))],
        })
    return chosen


def bom(tar_path: Path, installed: list, sha: str, pipeline: str) -> dict:
    lock_text, version, built = read_release(tar_path)
    parts = components(parse_lock(lock_text), installed)
    digest = hashlib.sha256(tar_path.read_bytes()).hexdigest()
    ref = f"pkg:generic/auth@{version}?vcs_url=git%2B{REPOSITORY}%40{sha}"
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, f'{ref}#{digest}')}",
        "metadata": {
            "timestamp": datetime.fromtimestamp(built, timezone.utc).isoformat().replace("+00:00", "Z"),
            "tools": {"components": [{"type": "application", "name": "auth scripts/release_sbom.py"}]},
            "component": {
                "type": "application", "bom-ref": "auth", "name": "auth", "version": version,
                "hashes": [{"alg": "SHA-256", "content": digest}],
                "externalReferences": [{"type": "vcs", "url": f"{REPOSITORY}@{sha}"}],
                "properties": [
                    {"name": "rodmena:git_sha", "value": sha},
                    {"name": "rodmena:ci_pipeline", "value": pipeline},
                    {"name": "rodmena:artifact", "value": tar_path.name},
                ],
            },
        },
        "components": parts,
        "dependencies": [
            {"ref": "auth", "dependsOn": [c["bom-ref"] for c in parts]},
            *({"ref": c["bom-ref"], "dependsOn": []} for c in parts),
        ],
    }


def main(argv: list) -> int:
    if len(argv) != 3:
        print("usage: python3 scripts/release_sbom.py <release.tar.gz> <installed.json> <out.cdx.json>",
              file=sys.stderr)
        return 2
    tar_path, installed_path, out = Path(argv[0]), Path(argv[1]), Path(argv[2])
    sha = os.environ.get("CI_COMMIT", "")
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        print("release_sbom: CI_COMMIT must hold the 40-hex commit being built", file=sys.stderr)
        return 2
    try:
        document = bom(tar_path, json.loads(installed_path.read_text()), sha, os.environ.get("CI_PIPELINE_ID", ""))
    except Refused as refused:
        print(f"release_sbom: {refused}", file=sys.stderr)
        return 1
    out.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    print(f"sbom: auth {document['metadata']['component']['version']} at {sha[:12]}, "
          f"{len(document['components'])} components, {out.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
