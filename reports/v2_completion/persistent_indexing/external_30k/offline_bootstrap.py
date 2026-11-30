"""
Offline Kaggle bootstrapper for the RepoNeedle V2 Stage 4.1 external 30K smoke benchmark.

Runs all setup, verification, qualification, 300-file smoke execution, validation, and
artifact-export stages with zero external network access, using a read-only Kaggle dataset
containing python/, wheelhouse/, benchmark/ (including reponeedle_30k.bundle), and MANIFEST.sha256.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path
from typing import Any

EXPECTED_PYTHON_VERSION = "3.12.10"
EXPECTED_30K_SHA256 = "9498fea5849c70bd31cde5e0025fb2edc82e47d9cb24546d7cebab6791326d94"
PYTHON_ARCHIVE_NAME = "cpython-3.12.10+20250529-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _canon(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def find_dataset_dir(explicit: str | Path | None = None, input_root: Path = Path("/kaggle/input")) -> Path:
    """Locate the uploaded offline dataset directory containing MANIFEST.sha256, python/, wheelhouse/, benchmark/."""
    required = ("MANIFEST.sha256", "python", "wheelhouse", "benchmark")
    if explicit is not None:
        cand = Path(explicit).resolve()
        missing = [r for r in required if not (cand / r).exists()]
        if missing:
            raise FileNotFoundError(f"Dataset directory {cand} is missing required entries: {missing}")
        return cand

    if input_root.is_dir():
        for candidate in [input_root, *sorted(input_root.iterdir())]:
            if not candidate.is_dir():
                continue
            if all((candidate / r).exists() for r in required):
                return candidate
            # Handle nested single-folder extraction
            for sub in sorted(candidate.iterdir()):
                if sub.is_dir() and all((sub / r).exists() for r in required):
                    return sub

    raise FileNotFoundError(
        f"Could not locate offline dataset under {input_root} with {required}. Pass --dataset-dir explicitly."
    )


def verify_manifest(dataset_dir: Path) -> dict[str, Any]:
    """Verify every file listed in MANIFEST.sha256."""
    manifest = dataset_dir / "MANIFEST.sha256"
    if not manifest.is_file():
        raise FileNotFoundError(f"Missing MANIFEST.sha256 in {dataset_dir}")
    checked = 0
    for line_no, raw in enumerate(manifest.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise ValueError(f"Malformed MANIFEST.sha256 line {line_no}: {raw!r}")
        expected_hash, rel = parts[0].lower(), parts[1].strip()
        target = dataset_dir / rel
        if not target.is_file():
            raise FileNotFoundError(f"Missing manifest file: {rel}")
        actual_hash = sha256_file(target)
        if actual_hash != expected_hash:
            raise ValueError(f"Manifest checksum mismatch for {rel}: expected {expected_hash}, got {actual_hash}")
        checked += 1
    if checked == 0:
        raise ValueError("MANIFEST.sha256 is empty")
    return {"ok": True, "files_verified": checked}


def verify_python_archive(dataset_dir: Path) -> Path:
    """Verify the standalone Linux CPython 3.12.10 archive against its .sha256 file."""
    tgz = dataset_dir / "python" / PYTHON_ARCHIVE_NAME
    sha_file = dataset_dir / "python" / (PYTHON_ARCHIVE_NAME + ".sha256")
    if not tgz.is_file():
        raise FileNotFoundError(f"Missing Python archive: {tgz}")
    if not sha_file.is_file():
        raise FileNotFoundError(f"Missing Python checksum file: {sha_file}")
    expected = sha_file.read_text(encoding="utf-8").strip().split()[0].lower()
    actual = sha256_file(tgz)
    if actual != expected:
        raise ValueError(f"Python archive SHA-256 mismatch: expected {expected}, got {actual}")
    return tgz


def extract_python(tgz: Path, dest_dir: Path) -> Path:
    """Safely extract standalone Python into writable dest_dir and verify CPython 3.12.10."""
    py_bin = dest_dir / "python" / "bin" / "python3.12"
    if not py_bin.exists():
        dest_dir.mkdir(parents=True, exist_ok=True)
        with tarfile.open(tgz, "r:gz") as tf:
            base = dest_dir.resolve()
            for member in tf.getmembers():
                member_path = (dest_dir / member.name).resolve()
                if not member_path.is_relative_to(base):
                    raise ValueError(f"Unsafe tar member path: {member.name}")
            tf.extractall(dest_dir)
    if not py_bin.is_file():
        raise FileNotFoundError(f"Extracted Python interpreter not found at {py_bin}")
    r = subprocess.run([str(py_bin), "-c", "import platform; print(platform.python_version())"],
                       capture_output=True, text=True, check=True)
    ver = r.stdout.strip()
    if ver != EXPECTED_PYTHON_VERSION:
        raise RuntimeError(f"Expected CPython {EXPECTED_PYTHON_VERSION}, got {ver!r}")
    return py_bin


def verify_wheelhouse(dataset_dir: Path, lock_path: Path) -> list[Path]:
    """Verify all 13 locked Linux wheels exist in wheelhouse/ and match lock SHA-256s."""
    wh_dir = dataset_dir / "wheelhouse"
    if not wh_dir.is_dir():
        raise FileNotFoundError(f"Missing wheelhouse directory: {wh_dir}")
    expected_pins: dict[str, tuple[str, str]] = {}
    for line in lock_path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        pkg_ver, hash_part = s.split("--hash=sha256:")
        name, ver = pkg_ver.strip().split("==")
        expected_pins[_canon(name)] = (ver.strip(), hash_part.strip().lower())

    wheels = sorted(wh_dir.glob("*.whl"))
    found_by_pkg: dict[str, Path] = {}
    for w in wheels:
        if "win_amd64" in w.name or "win32" in w.name:
            raise ValueError(f"Windows wheel not allowed in Linux wheelhouse: {w.name}")
        pkg = _canon(w.name.split("-")[0])
        found_by_pkg[pkg] = w

    missing = sorted(set(expected_pins) - set(found_by_pkg))
    if missing:
        raise FileNotFoundError(f"Missing locked wheels in {wh_dir}: {missing}")

    for pkg, (ver, exp_hash) in expected_pins.items():
        whl = found_by_pkg[pkg]
        actual_hash = sha256_file(whl)
        if actual_hash != exp_hash:
            raise ValueError(f"Wheel checksum mismatch for {whl.name}: expected {exp_hash}, got {actual_hash}")
        if f"-{ver}-" not in whl.name:
            raise ValueError(f"Wheel version mismatch for {whl.name}: expected {ver}")

    return [found_by_pkg[k] for k in sorted(expected_pins)]


def offline_pip_env(wheelhouse: Path, base_env: dict[str, str] | None = None) -> dict[str, str]:
    """Return environment configuring pip strictly offline without modifying rn30k.py."""
    env = dict(os.environ if base_env is None else base_env)
    env["PIP_NO_INDEX"] = "1"
    env["PIP_FIND_LINKS"] = str(wheelhouse.resolve())
    env["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
    return env


def verify_bundle(bundle_path: Path) -> str:
    if not bundle_path.is_file():
        raise FileNotFoundError(f"Missing Git bundle: {bundle_path}")
    r = subprocess.run(["git", "bundle", "verify", str(bundle_path)], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"git bundle verify failed: {r.stderr.strip()}")
    return r.stdout.strip()


def run_cmd(cmd: list[str], *, env: dict[str, str] | None = None, check: bool = True) -> subprocess.CompletedProcess:
    print("+", " ".join(cmd), flush=True)
    return subprocess.run(cmd, env=env, check=check)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dataset-dir", default=None, help="Path to uploaded Kaggle dataset (auto-detected under /kaggle/input)")
    ap.add_argument("--workdir", default="/kaggle/working/rn30k_work", help="Writable working directory")
    ap.add_argument("--python-dir", default="/kaggle/working/py312", help="Writable directory for extracted Python 3.12.10")
    ap.add_argument("--power-policy", default="cloud", choices=("auto", "strict", "cloud"))
    ap.add_argument("--smoke-files", type=int, default=300)
    ap.add_argument("--skip-smoke", action="store_true", help="Run setup + preflight + 30K dataset verify only")
    args = ap.parse_args()

    ds_dir = find_dataset_dir(args.dataset_dir)
    print("Stage 1: Located offline dataset at", ds_dir, flush=True)

    man = verify_manifest(ds_dir)
    print(f"Stage 2: MANIFEST.sha256 verified ({man['files_verified']} files)", flush=True)

    tgz = verify_python_archive(ds_dir)
    print("Stage 3: Python archive checksum verified:", tgz.name, flush=True)

    py312 = extract_python(tgz, Path(args.python_dir))
    print("Stage 4-5: Extracted and verified CPython 3.12.10 at", py312, flush=True)

    bench_dir = ds_dir / "benchmark"
    lock_path = bench_dir / "requirements-lock-linux.txt"
    wheels = verify_wheelhouse(ds_dir, lock_path)
    env = offline_pip_env(ds_dir / "wheelhouse")
    print(f"Stage 6: Verified {len(wheels)} offline wheels; configured PIP_NO_INDEX=1", flush=True)

    bundle = bench_dir / "reponeedle_30k.bundle"
    print("Stage 7: Git bundle verified:\n" + verify_bundle(bundle), flush=True)

    workdir = Path(args.workdir).resolve()
    rn30k_py = bench_dir / "rn30k.py"
    if not (workdir / "venv").exists():
        run_cmd([str(py312), str(rn30k_py), "setup", "--workdir", str(workdir), "--python", str(py312), "--source", "bundle"], env=env)
    else:
        print("Stage 8: Existing workdir setup detected at", workdir, flush=True)

    venv_py = workdir / "venv" / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")

    # Stage 9: Verify dependencies, revisions, and imports
    check_code = (
        "import json, sys; sys.path.insert(0, sys.argv[1]); import rn30k; "
        "p = rn30k.paths(sys.argv[2]); "
        "d, r, i = rn30k.check_dependencies(), rn30k.check_revisions(p), rn30k.check_imports(p); "
        "print(json.dumps({'deps': d['ok'], 'revs': r['ok'], 'imports': i['ok']}, indent=1)); "
        "assert d['ok'] and r['ok'] and i['ok']"
    )
    run_cmd([str(venv_py), "-c", check_code, str(bench_dir), str(workdir)], env=env)

    # Stage 10: Full resource qualification
    preflight_dir = workdir / "preflight_standalone"
    pf_rc = run_cmd(
        [str(venv_py), str(rn30k_py), "preflight", "--workdir", str(workdir),
         "--results", str(preflight_dir), "--power-policy", args.power_policy],
        env=env, check=False,
    ).returncode
    print("Stage 10: preflight exit code =", pf_rc, flush=True)

    # Stage 11: Verify 30K dataset checksum
    ds_verify_out = workdir / "dataset_30k_verify.json"
    run_cmd([
        str(venv_py), str(bench_dir / "verify_datasets.py"),
        "--candidate-root", str(workdir / "trees" / "stage4_1_42b59bb"),
        "--workload", "reduced 30000",
        "--out", str(ds_verify_out),
    ], env=env)

    # Stage 12-13: Smoke benchmark execution & validation
    smoke_rc = 0
    if not args.skip_smoke:
        smoke_dir = workdir / "results" / "smoke_offline"
        smoke_rc = run_cmd([
            str(venv_py), str(rn30k_py), "run",
            "--workdir", str(workdir),
            "--smoke-files", str(args.smoke_files),
            "--power-policy", args.power_policy,
            "--results", str(smoke_dir),
        ], env=env, check=False).returncode
        val_file = smoke_dir / "validation.json"
        if val_file.is_file():
            val = json.loads(val_file.read_text(encoding="utf-8"))
            print("Stage 13: Smoke validation status:", val.get("status"), flush=True)

    # Stage 14: Export all raw evidence and checksums (even if smoke failed)
    export_dir = workdir.parent
    out_tar = export_dir / "reponeedle_offline_smoke_results.tar.gz"
    with tarfile.open(out_tar, "w:gz") as tf:
        for item in ("setup.json", "dataset_30k_verify.json", "preflight_standalone", "results"):
            p = workdir / item
            if p.exists():
                tf.add(p, arcname=item)
    tar_sha = sha256_file(out_tar)
    (export_dir / "reponeedle_offline_smoke_results.tar.gz.sha256").write_text(
        f"{tar_sha}  {out_tar.name}\n", encoding="utf-8"
    )
    print(f"Stage 14: Exported {out_tar} ({out_tar.stat().st_size} bytes) sha256:{tar_sha}", flush=True)
    return smoke_rc


if __name__ == "__main__":
    sys.exit(main())
