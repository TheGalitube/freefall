"""The Intel Mac download: the right pinned runtime, a cryptography built from
its hash-locked source (PyPI has no Intel Mac wheel since 49), and a release
that carries it beside the Apple silicon DMG."""

import base64
import hashlib
import importlib.util
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


dmg = load("dmg_brain")
intel = load("intel_cryptography")


def test_each_mac_has_its_own_pinned_runtime():
    arm, x86 = dmg.RUNTIMES["arm64"], dmg.RUNTIMES["x86_64"]
    assert dmg.RUNTIME is arm
    assert "-aarch64-apple-darwin-" in arm["asset"] and "-x86_64-apple-darwin-" in x86["asset"]
    # One CPython for both: the lock and the pruning are for this version.
    assert (arm["python"], arm["release"]) == (x86["python"], x86["release"])
    assert arm["sha256"] != x86["sha256"] and len(x86["sha256"]) == 64
    for r in (arm, x86):
        assert r["asset"].startswith(f"cpython-{r['python']}+{r['release']}-")
        assert dmg.runtime_url(r).endswith(r["asset"].replace("+", "%2B"))


def test_the_intel_runtime_is_fetched_by_its_own_hash(tmp_path, monkeypatch):
    asked = []

    def curl(argv, **kwargs):
        asked.append(argv[-1])
        Path(argv[argv.index("-o") + 1]).write_bytes(b"something else")

    monkeypatch.setattr(dmg.subprocess, "run", curl)
    with pytest.raises(SystemExit, match=dmg.RUNTIMES["x86_64"]["sha256"]):
        dmg.fetch(tmp_path, dmg.RUNTIMES["x86_64"])
    assert "x86_64-apple-darwin" in asked[0]
    assert not list(tmp_path.iterdir())


def test_lock_subset_keeps_whole_entries():
    lock = dmg.LOCK.read_text(encoding="utf-8")
    full = dmg.parse_lock(lock)
    only = dmg.parse_lock(intel.lock_subset(lock, {"cryptography"}))
    rest = dmg.parse_lock(intel.lock_subset(lock, set(full) - {"cryptography"}))
    assert only == {"cryptography": full["cryptography"]}
    assert only | rest == full
    with pytest.raises(SystemExit, match="nothing-like-it"):
        intel.lock_subset(lock, {"nothing-like-it"})


def test_the_build_tools_are_pinned_by_hash():
    tools = dmg.parse_lock(intel.TOOLS_LOCK.read_text(encoding="utf-8"))
    assert set(tools) == {"maturin"} and tools["maturin"][0] == intel.MATURIN
    assert tools["maturin"][1]
    # The other tools come from the brain's own lock.
    assert set(intel.TOOLS_FROM_BRAIN_LOCK) <= set(dmg.parse_lock(dmg.LOCK.read_text(encoding="utf-8")))


def test_build_env_is_static_isolated_and_leaves_no_build_path(tmp_path, monkeypatch):
    monkeypatch.setenv("RUSTFLAGS", "-C target-cpu=native")
    monkeypatch.setenv("PIP_INDEX_URL", "https://example.invalid")
    env = intel.build_env(tmp_path, tmp_path / "openssl", tmp_path / "venv")
    assert env["OPENSSL_STATIC"] == "1" and env["OPENSSL_DIR"] == str(tmp_path / "openssl")
    assert env["MACOSX_DEPLOYMENT_TARGET"] == "14.0"  # LSMinimumSystemVersion
    assert "RUSTFLAGS" not in env and "PIP_INDEX_URL" not in env
    assert env["CARGO_ENCODED_RUSTFLAGS"] == f"--remap-path-prefix={tmp_path}=/build"
    assert Path(env["CARGO_HOME"]).is_relative_to(tmp_path)
    assert env["PATH"].startswith(str(tmp_path / "venv" / "bin"))
    plist = (ROOT / "app/Resources/Freefall-Info.plist").read_text(encoding="utf-8")
    assert f"<key>LSMinimumSystemVersion</key>\n\t<string>{env['MACOSX_DEPLOYMENT_TARGET']}</string>" in plist


def test_the_wheel_names_no_build_path_and_its_record_still_matches(tmp_path):
    # The first Intel build stopped here: maturin's SBOM held the build folder.
    work = tmp_path / "work"
    info = "cryptography-1.dist-info"
    sbom = f'{{"ref": "path+file://{work}/src"}}'.encode()
    files = {"cryptography/a.py": b"a = 1\n", f"{info}/sboms/rust.json": sbom}

    def row(name, data):
        return (
            f"{name},sha256={base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b'=').decode()},{len(data)}"
        )

    wheel = tmp_path / "cryptography-1-cp313-abi3-macosx_14_0_x86_64.whl"
    with zipfile.ZipFile(wheel, "w") as z:
        for name, data in files.items():
            z.writestr(name, data)
        z.writestr(f"{info}/RECORD", "\n".join([*(row(n, d) for n, d in files.items()), f"{info}/RECORD,,"]) + "\n")
    intel.hide_build_path(wheel, work)
    with zipfile.ZipFile(wheel) as z:
        got = {n: z.read(n) for n in z.namelist()}
    assert got[f"{info}/sboms/rust.json"] == b'{"ref": "path+file:///build/src"}'
    assert got["cryptography/a.py"] == files["cryptography/a.py"]
    record = got.pop(f"{info}/RECORD").decode().splitlines()
    assert record == [*(row(n, d) for n, d in got.items()), f"{info}/RECORD,,"]


def test_openssl_never_loads_a_config_file_or_modules():
    assert {"no-shared", "no-module", "no-autoload-config"} <= set(intel.OPENSSL_FLAGS)


@pytest.mark.skipif(sys.platform == "win32", reason="reads the POSIX build script")
def test_release_and_ci_build_the_intel_dmg_on_an_intel_mac():
    release = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
    job = release.split("\n  dmg:\n", 1)[1].split("\n  appimage:\n", 1)[0]
    assert "os: macos-15-intel" in job and "out/Freefall-macOS-intel.dmg" in job
    assert "os: macos-latest" in job and "out/Freefall-macOS.dmg" in job
    ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert "scripts/build_dmg.sh --check" in ci.split("\n  mac-intel:\n", 1)[1].split("\n  gitleaks:\n", 1)[0]
