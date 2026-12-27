"""Build the `cryptography` wheel for the Intel Mac DMG from source.

PyPI has had no Intel Mac wheel of it since version 49, and older versions have
known advisories, so scripts/dmg_brain.py builds the pinned version here:

- cryptography: its sdist, by the SHA-256 in scripts/brain-lock.txt;
- OpenSSL: a static build of the source pinned below, with the version and
  flags the project's own wheels use (github.com/pyca/infra,
  cryptography-linux/openssl-version.sh);
- maturin: scripts/intel-build-lock.txt; cffi, pycparser and setuptools: the
  brain's lock; the Rust crates: the Cargo.lock inside the sdist.

Needs an Intel Mac (or an x86_64 shell), the Command Line Tools and Rust.
When cryptography is bumped in pyproject.toml, bump OPENSSL here too.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
import shutil
import subprocess
import tarfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

OPENSSL = {
    "version": "4.1.1",
    "asset": "openssl-4.1.1.tar.gz",
    "sha256": "cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62",
}
OPENSSL_URL = f"https://github.com/openssl/openssl/releases/download/openssl-{OPENSSL['version']}/{OPENSSL['asset']}"
OPENSSL_TARGET = "darwin64-x86_64-cc"
# pyca's flags, plus no-autoload-config: OpenSSL must not read a config file
# from the user's Mac (/private/etc/ssl holds Apple's, for LibreSSL).
OPENSSL_FLAGS = (
    "no-zlib no-shared no-module no-comp no-apps no-docs no-sm2-precomp no-atexit "
    "enable-ec_nistp_64_gcc_128 no-tests no-autoload-config"
).split()
MACOS_MIN = "14.0"  # LSMinimumSystemVersion in app/Resources/Freefall-Info.plist

MATURIN = "1.17.1"
TOOLS_LOCK = ROOT / "scripts" / "intel-build-lock.txt"
TOOLS_FROM_BRAIN_LOCK = ("cffi", "pycparser", "setuptools")
INDEX_URL = "https://pypi.org/simple"


def lock_subset(text: str, names: set[str]) -> str:
    """The entries of a pip hash lock for `names`, unchanged."""
    out, keep, seen = [], False, set()
    for line in text.splitlines(keepends=True):
        m = re.match(r"([A-Za-z0-9_.\-]+)==", line)
        if m:
            name = re.sub(r"[-_.]+", "-", m.group(1)).lower()
            keep = name in names
            seen.add(name)
        if keep:
            out.append(line)
    if names - seen:
        raise SystemExit(f"error: not in the lock: {', '.join(sorted(names - seen))}")
    return "".join(out)


def build_env(work: Path, openssl: Path, venv: Path) -> dict[str, str]:
    """The environment of the wheel build: no pip, Python, Rust or OpenSSL
    setting of this machine, and no build path left in the binary."""
    drop = ("PIP_", "PYTHON", "CARGO_", "RUSTFLAGS", "OPENSSL_", "MATURIN_", "PYO3_")
    env = {k: v for k, v in os.environ.items() if not k.startswith(drop)}
    env.update(
        PATH=f"{venv / 'bin'}{os.pathsep}{os.environ.get('PATH', '')}",
        PIP_CONFIG_FILE=os.devnull,
        PIP_NO_INPUT="1",
        TMPDIR=str(work),
        CARGO_HOME=str(work / "cargo"),
        CARGO_ENCODED_RUSTFLAGS=f"--remap-path-prefix={work}=/build",
        CARGO_PROFILE_RELEASE_STRIP="symbols",
        MACOSX_DEPLOYMENT_TARGET=MACOS_MIN,
        OPENSSL_DIR=str(openssl),
        OPENSSL_STATIC="1",
    )
    return env


def _run(argv: list, what: str, cwd: Path, env: dict[str, str]) -> None:
    out = subprocess.run([str(a) for a in argv], cwd=cwd, env=env, capture_output=True, text=True)
    if out.returncode != 0:
        raise SystemExit(f"error: could not {what}:\n{out.stdout[-3000:]}{out.stderr[-6000:]}")


def build_openssl(tarball: Path, work: Path) -> Path:
    """Static libssl and libcrypto with their headers; returns the folder."""
    with tarfile.open(tarball) as tar:
        tar.extractall(work, filter="data")
    src = work / f"openssl-{OPENSSL['version']}"
    stage = work / "openssl-stage"
    env = {k: v for k, v in os.environ.items() if not k.startswith(("CFLAGS", "CPPFLAGS", "LDFLAGS", "OPENSSL_"))}
    env["MACOSX_DEPLOYMENT_TARGET"] = MACOS_MIN
    # Installed under DESTDIR, so the paths compiled in are these, not the build folder.
    where = ["--prefix=/usr/local", "--libdir=lib", "--openssldir=/private/etc/ssl"]
    _run(["perl", "./Configure", OPENSSL_TARGET, *where, *OPENSSL_FLAGS], "configure OpenSSL", src, env)
    _run(["make", f"-j{os.cpu_count() or 2}"], "build OpenSSL", src, env)
    _run(["make", "install_dev", f"DESTDIR={stage}"], "stage OpenSSL", src, env)
    return stage / "usr" / "local"


def hide_build_path(wheel: Path, work: Path) -> None:
    """maturin's SBOM names the crates by their path in `work`: write /build
    instead, as in the binary, and keep the wheel's RECORD right."""
    with zipfile.ZipFile(wheel) as z:
        files = [(i, z.read(i)) for i in z.infolist()]
    rows = {}
    for n, (info, data) in enumerate(files):
        if "/sboms/" in info.filename and str(work).encode() in data:
            data = data.replace(str(work).encode(), b"/build")
            files[n] = (info, data)
            digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
            rows[info.filename] = f"{info.filename},sha256={digest},{len(data)}"
    tmp = wheel.with_suffix(".tmp")
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as z:
        for info, data in files:
            if info.filename.endswith(".dist-info/RECORD"):
                lines = data.decode("utf-8").splitlines()
                data = "".join(rows.get(ln.split(",", 1)[0], ln) + "\n" for ln in lines).encode("utf-8")
            z.writestr(info, data)
    tmp.replace(wheel)


def build_wheel(py: Path, openssl_tarball: Path, lock: Path, work: Path) -> Path:
    """The cryptography wheel for `py`, built inside `work`."""
    if shutil.which("cargo") is None:
        raise SystemExit("error: the Intel DMG builds cryptography from source and needs Rust: https://rustup.rs")
    work = work.resolve()  # the compiler sees the resolved path, so the remap must name it
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    openssl = build_openssl(openssl_tarball, work)
    venv = work / "venv"
    env = build_env(work, openssl, venv)
    text = lock.read_text(encoding="utf-8")
    tools, sdist = work / "tools.txt", work / "cryptography.txt"
    tools.write_text(
        lock_subset(text, set(TOOLS_FROM_BRAIN_LOCK)) + TOOLS_LOCK.read_text(encoding="utf-8"), encoding="utf-8"
    )
    sdist.write_text(lock_subset(text, {"cryptography"}), encoding="utf-8")
    _run([py, "-I", "-m", "venv", venv], "make the build environment", work, env)
    pip = [venv / "bin" / "python", "-I", "-m", "pip", "--disable-pip-version-check", "--no-cache-dir"]
    locked = ["--no-deps", "--require-hashes", "--index-url", INDEX_URL]
    _run([*pip, "install", *locked, "--only-binary", ":all:", "-r", tools], "install the build tools", work, env)
    wheels = work / "wheels"
    _run(
        [*pip, "wheel", *locked, "--no-build-isolation", "--no-binary", "cryptography", "-w", wheels, "-r", sdist],
        "build cryptography",
        work,
        env,
    )
    found = list(wheels.glob("cryptography-*.whl"))
    if len(found) != 1:
        raise SystemExit(f"error: expected one cryptography wheel, found {[p.name for p in found]}")
    hide_build_path(found[0], work)
    return found[0]
