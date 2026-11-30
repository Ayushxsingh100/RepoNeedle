"""
Negative and positive tests for offline_bootstrap.py and reponeedle_offline_smoke.ipynb.
"""

from __future__ import annotations

import hashlib
import io
import json
import sys
import tarfile
from pathlib import Path
from unittest import mock

import pytest

EXT_30K = Path(__file__).resolve().parents[1] / "reports" / "v2_completion" / "persistent_indexing" / "external_30k"
if str(EXT_30K) not in sys.path:
    sys.path.insert(0, str(EXT_30K))

import offline_bootstrap as ob  # noqa: E402


def _make_mini_lock_and_wheels(ds_dir: Path) -> Path:
    wh = ds_dir / "wheelhouse"
    wh.mkdir(parents=True, exist_ok=True)
    w1 = wh / "annotated_types-0.8.0-py3-none-any.whl"
    w1.write_bytes(b"fake_wheel_bytes")
    h1 = hashlib.sha256(w1.read_bytes()).hexdigest()
    lock = ds_dir / "benchmark" / "requirements-lock-linux.txt"
    lock.parent.mkdir(parents=True, exist_ok=True)
    lock.write_text(f"annotated-types==0.8.0 --hash=sha256:{h1}\n", encoding="utf-8")
    return lock


def test_notebook_has_valid_python3_kernelspec() -> None:
    nb = json.loads((EXT_30K / "reponeedle_offline_smoke.ipynb").read_text(encoding="utf-8"))
    assert nb["metadata"]["kernelspec"]["name"] == "python3"
    assert nb["nbformat"] == 4


def test_offline_pip_env_sets_strict_vars(tmp_path: Path) -> None:
    env = ob.offline_pip_env(tmp_path, base_env={"PATH": "/usr/bin"})
    assert env["PIP_NO_INDEX"] == "1"
    assert env["PIP_FIND_LINKS"] == str(tmp_path.resolve())


def test_missing_kaggle_dataset_files(tmp_path: Path) -> None:
    empty = tmp_path / "kaggle_input"
    empty.mkdir()
    with pytest.raises(FileNotFoundError):
        ob.find_dataset_dir(input_root=empty)
    with pytest.raises(FileNotFoundError):
        ob.find_dataset_dir(explicit=empty)


def test_manifest_mismatch_and_missing_file(tmp_path: Path) -> None:
    f = tmp_path / "hello.txt"
    f.write_text("hello", encoding="utf-8")
    h = hashlib.sha256(b"hello").hexdigest()
    (tmp_path / "MANIFEST.sha256").write_text(f"{h}  hello.txt\n", encoding="utf-8")
    assert ob.verify_manifest(tmp_path)["files_verified"] == 1

    f.write_text("corrupted", encoding="utf-8")
    with pytest.raises(ValueError, match="Manifest checksum mismatch"):
        ob.verify_manifest(tmp_path)


def test_missing_and_corrupted_wheel(tmp_path: Path) -> None:
    lock = _make_mini_lock_and_wheels(tmp_path)
    assert len(ob.verify_wheelhouse(tmp_path, lock)) == 1

    w1 = tmp_path / "wheelhouse" / "annotated_types-0.8.0-py3-none-any.whl"
    w1.write_bytes(b"tampered")
    with pytest.raises(ValueError, match="Wheel checksum mismatch"):
        ob.verify_wheelhouse(tmp_path, lock)

    w1.unlink()
    with pytest.raises(FileNotFoundError, match="Missing locked wheels"):
        ob.verify_wheelhouse(tmp_path, lock)


def test_corrupted_python_archive_and_wrong_python_version(tmp_path: Path) -> None:
    py_dir = tmp_path / "python"
    py_dir.mkdir()
    tgz = py_dir / ob.PYTHON_ARCHIVE_NAME
    tgz.write_bytes(b"not_valid_python")
    (py_dir / (ob.PYTHON_ARCHIVE_NAME + ".sha256")).write_text("0" * 64 + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Python archive SHA-256 mismatch"):
        ob.verify_python_archive(tmp_path)

    # Create a valid tar.gz containing python/bin/python3.12, mock subprocess returning 3.13.18 -> RuntimeError
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w:gz") as tf:
        info = tarfile.TarInfo("python/bin/python3.12")
        payload = b"#!/bin/sh\n"
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    tgz.write_bytes(tar_buf.getvalue())
    (py_dir / (ob.PYTHON_ARCHIVE_NAME + ".sha256")).write_text(
        hashlib.sha256(tgz.read_bytes()).hexdigest() + "\n", encoding="utf-8"
    )
    assert ob.verify_python_archive(tmp_path) == tgz

    with mock.patch.object(ob.subprocess, "run", return_value=mock.Mock(stdout="3.13.18\n")):
        with pytest.raises(RuntimeError, match="Expected CPython 3.12.10"):
            ob.extract_python(tgz, tmp_path / "extracted")


def test_missing_and_corrupted_git_bundle(tmp_path: Path) -> None:
    missing = tmp_path / "missing.bundle"
    with pytest.raises(FileNotFoundError, match="Missing Git bundle"):
        ob.verify_bundle(missing)

    bad = tmp_path / "bad.bundle"
    bad.write_bytes(b"not a git bundle")
    with pytest.raises(RuntimeError, match="git bundle verify failed"):
        ob.verify_bundle(bad)
