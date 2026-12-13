import gzip
import hashlib
import io
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOCK = Path("deploy/uptime/requirements.txt")
EXPORT = [
    "uv", "export", "-q", "--frozen", "--no-dev", "--extra", "c", "--extra", "migrations", "--extra", "server",
    "--no-emit-project", "--no-header", "--format", "requirements-txt",
]
EXECUTABLE = {"deploy/build-venv", "deploy/install"}
EXTRA_FILES = [
    "gunicorn_config.py",
    "scripts/provision_audit_partitions.py",
    "scripts/replay_namespace.py",
    "deploy/build-venv",
    "deploy/install",
    "deploy/uptime/requirements.txt",
    "deploy/uptime/auth.service",
    "deploy/uptime/auth-audit-partitions.service",
    "deploy/uptime/auth-audit-partitions.timer",
]
FORBIDDEN = re.compile(r"(^|/)(\.env|\.git|.*\.pem|.*\.key|id_[a-z0-9]+|\.issue\.db)(/|$)")


def fail(message: str) -> None:
    print(f"make_release: {message}", file=sys.stderr)
    sys.exit(1)


def lock_is_current(scratch: Path) -> None:
    fresh = scratch / "requirements.txt"
    subprocess.run([*EXPORT, "-o", str(fresh)], cwd=ROOT, check=True)
    if fresh.read_bytes() != (ROOT / LOCK).read_bytes():
        fail(f"{LOCK} does not match uv.lock; regenerate it with: {' '.join(EXPORT)} -o {LOCK}")


def unpack_wheel(scratch: Path, stage: Path) -> str:
    out = scratch / "dist"
    subprocess.run(["uv", "build", "-q", "--wheel", "-o", str(out)], cwd=ROOT, check=True)
    wheels = list(out.glob("auth-*-py3-none-any.whl"))
    if len(wheels) != 1:
        fail(f"expected one wheel, found {[w.name for w in wheels]}")
    with zipfile.ZipFile(wheels[0]) as wheel:
        for info in wheel.infolist():
            if info.is_dir():
                continue
            name = info.filename
            if name.startswith("/") or ".." in Path(name).parts:
                fail(f"wheel member {name!r} is not a plain relative path")
            target = stage / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(wheel.read(info))
    return wheels[0].name.split("-")[1]


def members(stage: Path) -> list:
    found = []
    for dirpath, dirnames, filenames in os.walk(stage):
        dirnames.sort()
        for name in [*dirnames, *sorted(filenames)]:
            path = Path(dirpath, name)
            rel = path.relative_to(stage).as_posix()
            if path.is_symlink() or not (path.is_file() or path.is_dir()):
                fail(f"{rel} is neither a regular file nor a directory")
            if FORBIDDEN.search(rel):
                fail(f"{rel} must not ship in a release")
            found.append((rel, path))
    return sorted(found)


def write_tar(stage: Path, out: Path, mtime: int) -> None:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for rel, path in members(stage):
            info = tarfile.TarInfo(rel)
            info.mtime, info.uid, info.gid, info.uname, info.gname = mtime, 0, 0, "", ""
            if path.is_dir():
                info.type, info.mode = tarfile.DIRTYPE, 0o755
                tar.addfile(info)
                continue
            data = path.read_bytes()
            info.size, info.mode = len(data), 0o755 if rel in EXECUTABLE else 0o644
            tar.addfile(info, io.BytesIO(data))
    with open(out, "wb") as handle, gzip.GzipFile(fileobj=handle, mode="wb", mtime=0, filename="") as gz:
        gz.write(raw.getvalue())


def verify(out: Path, scratch: Path, version: str) -> int:
    target = scratch / "extract"
    with tarfile.open(out) as tar:
        names = tar.getnames()
        for member in tar.getmembers():
            if not (member.isfile() or member.isdir()):
                fail(f"{member.name} is not a regular file or directory")
        tar.extractall(target, filter="data")
    for required in [*EXTRA_FILES, "auth/main.py", "auth/migrations/__init__.py", f"auth-{version}.dist-info/METADATA"]:
        if not (target / required).is_file():
            fail(f"{required} is missing from the release")
    for name in EXECUTABLE:
        if not os.access(target / name, os.X_OK):
            fail(f"{name} is not executable after extraction")
    return len(names)


def main(argv: list) -> int:
    if len(argv) != 1:
        fail("usage: python scripts/make_release.py <out.tar.gz>")
    out = Path(argv[0]).resolve()
    mtime = int(subprocess.run(["git", "log", "-1", "--format=%ct"], cwd=ROOT, capture_output=True,
                               text=True).stdout.strip() or 0)
    with tempfile.TemporaryDirectory() as tmp:
        scratch = Path(tmp)
        lock_is_current(scratch)
        stage = scratch / "stage"
        stage.mkdir()
        version = unpack_wheel(scratch, stage)
        for rel in EXTRA_FILES:
            (stage / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / rel, stage / rel)
        write_tar(stage, out, mtime)
        count = verify(out, scratch, version)
    digest = hashlib.sha256(out.read_bytes()).hexdigest()
    print(f"release auth {version}: {out.name} {out.stat().st_size} bytes, {count} members, sha256 {digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
