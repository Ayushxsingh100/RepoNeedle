# RepoNeedle Stage 4.1 — Offline Kaggle Smoke Execution Guide

This package runs the RepoNeedle V2 Stage 4.1 **300-file diagnostic smoke benchmark** on Kaggle with **Internet OFF** and **CPU-only** execution.

## Contents
- `python/` — Official standalone CPython 3.12.10 (`python-build-standalone` `20250529`, `x86_64-unknown-linux-gnu-install_only_stripped.tar.gz`) + `.sha256`
- `wheelhouse/` — All 13 locked `cp312` `manylinux` / `py3-none-any` wheels matching `requirements-lock-linux.txt`
- `benchmark/` — Reviewed `external_30k` tooling (`a43f592`), `reponeedle_30k.bundle` (pinned `60fbfc0`, `643fa22`, `42b59bb`), and offline bootstrapper
- `reponeedle_offline_smoke.ipynb` — 14-stage Kaggle notebook (`python3` kernelspec)
- `offline_bootstrap.py` — Plain Python fallback/CLI runner
- `MANIFEST.sha256` & `PROVENANCE.json` — Package integrity manifest and provenance

## How Offline `pip` Works Without Modifying `rn30k.py`
`offline_bootstrap.py` sets `PIP_NO_INDEX=1` and `PIP_FIND_LINKS=<dataset>/wheelhouse` in the environment passed to `rn30k.py setup --source bundle`, so `pip install --require-hashes --no-deps --only-binary=:all:` resolves every wheel strictly from `wheelhouse/` with zero network access.

## Kaggle Upload & Execution
1. Upload `RepoNeedle_Kaggle_Offline_Smoke.zip` as a **Private Kaggle Dataset** (e.g. `reponeedle-stage4-1-offline-smoke`).
2. Create a Kaggle Notebook with **Accelerator: None (CPU-only)** and **Internet: OFF**, attach the dataset, and either import `reponeedle_offline_smoke.ipynb` or run:
   ```python
   !python3 /kaggle/input/<your-dataset-slug>/offline_bootstrap.py
   ```
3. Download `/kaggle/working/reponeedle_offline_smoke_results.tar.gz` and `.sha256` for independent review.

## Limitations
- Smoke results (`SMOKE_PASS`) validate pipeline integrity only and never certify the full 30K benchmark.
- Resource monitoring (`linux_resource_monitor.json`) relies on 2s polling and available cgroup/vmstat OOM counters; timestamp overlap alone does not prove uninterrupted coverage if the process is killed externally.
