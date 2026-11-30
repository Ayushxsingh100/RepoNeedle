# RepoNeedle Stage 4.1 — Linux/Kaggle External 30K Benchmark Port Report

## 1. Purpose and Scope

This document describes the Linux and Kaggle CPU-notebook execution port of the RepoNeedle V2 Stage 4.1 external 30,000-file scalability benchmark (`reports/v2_completion/persistent_indexing/external_30k/`).

- **Baseline benchmark tooling:** PR #30 (`bench/stage4.1-external-30k`, commit `d767198ec43838b6b440cd3fbe8f970ba8bc856c`).
- **Pinned benchmark revisions (unmodified):**
  - Stage 3 (`baseline`): `60fbfc072dcb35209aaea113ecd4162a9092a432`
  - Stage 4 (`intern`): `643fa228a9ca01cf0088aa078f20856d77a4790e`
  - Stage 4.1 (`candidate`): `42b59bb13fab027e104e31f3faf22d6069f9310c`
- **No production retrieval algorithms or pinned benchmark harnesses were modified.**

## 2. Audit of Existing Windows Implementation

Inspecting `rn30k.py`, `expected.json`, `requirements-lock.txt`, `verify_datasets.py`, and the pinned `stage4_benchmark.py` / `stage3_benchmark.py` / `stage2_benchmark.py` / `stage1_benchmark.py` identified the following Windows-specific assumptions:

1. **Virtual environment path:** `rn30k.py` hardcoded `venv/Scripts/python.exe` instead of `venv/bin/python` on POSIX.
2. **Python launcher:** `cmd_setup()` assumed `py -3.12`. Linux requires an isolated Python 3.12.10 installation (e.g., via `uv python install 3.12.10`) passed via `--python` or invoked directly.
3. **Power & battery detection:** `rn30k.py` `power_status()` used `GetSystemPowerStatus` and returned `unsupported_platform` on non-Windows. In the pinned harness (`stage4_benchmark.py`), `ac_power()` returns `None` on non-Windows, recording `ac_power: [None, None]` per phase.
4. **Keep-awake & sleep events:** Pinned `stage3_benchmark.keep_awake(True)` returns `False` on non-Windows, and `power_events_since()` returns `[]`. `rn30k.py`'s validator previously required `keep_awake_requested is True`, which would always fail on Linux.
5. **Memory accounting & qualification:** `rn30k.py` `memory_status()` used `GlobalMemoryStatusEx`. On Linux, `stage2_benchmark.py` sets `peak_committed_bytes == peak_rss_bytes == ru_maxrss * 1024` and reads host `SC_AVPHYS_PAGES`, which ignores container cgroup limits.
6. **CPU & execution environment:** `rn30k.py` used `GetSystemTimes`, PowerShell `Get-CimInstance`, and `powercfg`.
7. **Temp directories:** `clean_env()` set `TEMP` and `TMP` but not `TMPDIR` (which Python's `tempfile` checks first on Linux).
8. **Dependency lock:** `requirements-lock.txt` pinned `win_amd64` wheel SHA-256 hashes for `numpy`, `scipy`, and `pydantic-core`.
9. **Storage qualification:** `shutil.disk_usage()` inside containers (e.g., Kaggle's `/kaggle/working`) can report host-wide backing filesystem capacity (2.5 TB) rather than the notebook's writable quota (~20 GiB).

## 3. Container-Aware Resource Qualification (`linux_probes.py`)

`linux_probes.py` implements container-aware qualification supporting both **cgroup v2** and **cgroup v1**:

- **Hierarchy discovery:** Parses `/proc/self/mountinfo` and `/proc/self/cgroup` to resolve actual cgroup v2/v1 mount points (never assuming conventional paths) and walks every visible ancestor directory up to the mount root. If a container cgroup namespace hides higher-level ancestors (`mountinfo` root != `/`), `namespace_hidden_ancestors: true` is recorded explicitly.
- **Effective memory:** For every finite ancestor (and leaf) limit (`memory.max` on v2, `memory.limit_in_bytes` < 2^60 on v1), computes headroom against **that level's own** `memory.current` / `memory.usage_in_bytes`, taking the minimum across host available memory and all finite cgroup levels:
  - `total_bytes = min(host_total_bytes, min_finite_ancestor_limit_bytes)`
  - `available_bytes = min(host_available_bytes, *[max(0, lim - cur) for each finite level])`
  - Enforces **>= 30 GiB effective total** and **>= 16 GiB effective available** (refusing if any finite ancestor/leaf limit lacks readable current usage or if values are missing/malformed).
- **CPU, quota & throttling:** Records `/proc/cpuinfo` model, `platform.machine()`, `os.sched_getaffinity(0)`, cgroup `cpu.max` / `cfs_quota_us` effective core quota, and `cpu.stat` (`nr_periods`, `nr_throttled`, `throttled_usec`).
- **Storage:** Checks `/proc/mounts` for mountpoint and `fstype`, performs an explicit write+fsync+read+unlink probe, and flags `capacity_may_reflect_host_backing_store` on `overlay`/`tmpfs`/`fuse.*`.
- **Background monitor:** `LinuxResourceMonitor` polls cgroup memory, `memory.events` (`oom`, `oom_kill`), `cpu.stat`, `memory.pressure` (PSI), and `/proc/vmstat` (`pswpin`, `pswpout`, `pgmajfault`) every 2 seconds during execution, writing `linux_resource_monitor.json`.

## 4. Cloud Power Policy

- **Windows policy (preserved):** Unchanged (`mains`, `not_applicable_no_system_battery`, `battery`, `unknown_with_battery`).
- **Linux policy (`--power-policy {strict,cloud}`, default `strict`):**
  1. `mains`: `/sys/class/power_supply` reports `Mains` `online=1` and no discharging battery -> accepted.
  2. `battery`: `/sys/class/power_supply` reports a discharging battery -> refused.
  3. `not_applicable_cloud_container`: No `/sys/class/power_supply` AC/battery interface, container/cloud markers detected (`/.dockerenv`, `/proc/1/cgroup`, non-root cgroup, `KAGGLE_*` env), AND `--power-policy cloud` explicitly passed -> accepted and recorded in `preflight.json`, `postflight.json`, and `validation.json`.
  4. `unknown_power_environment`: Unclassified hardware or missing `--power-policy cloud` -> refused.
- **Limitations & comparability:** Cloud containers do not expose physical AC/battery telemetry, and `stage4_benchmark.py` records `ac_power: [None, None]` and `keep_awake_requested: False`. While `--require-ac` still executes its 30s wait before each phase, cloud CPU throttling is monitored via cgroup `cpu.stat` (`nr_throttled`) rather than `GetSystemPowerStatus`.

## 5. Python 3.12.10 & Linux Dependency Lock

- Kaggle's system Python (3.13.18) is never modified or used for the benchmark.
- `uv python install 3.12.10` provisions an isolated CPython 3.12.10 interpreter; `rn30k.py setup --python <path>` creates `workdir/venv` and installs `requirements-lock-linux.txt` with `--require-hashes --no-deps --only-binary=:all:`.
- `requirements-lock-linux.txt` pins the exact same 13 package versions as `requirements-lock.txt`, with PyPI `manylinux_2_17`/`manylinux_2_27`/`manylinux_2_28` `x86_64` (`cp312`) and `py3-none-any` SHA-256 hashes (100% compatible with Kaggle's `glibc 2.39`).

## 6. Memory Accounting Differences (Linux vs Windows)

On Linux, the unmodified pinned `stage2_benchmark.py` / `stage4_benchmark.py` records:
- `peak_rss_bytes = ru_maxrss * 1024`
- `peak_committed_bytes = peak_rss_bytes` (NOT Windows `PeakPagefileUsage`)
- `available_physical_bytes_at_start = SC_AVPHYS_PAGES * SC_PAGE_SIZE` (host-wide, not cgroup headroom)

Linux results must therefore be kept separate from Windows results (`KAGGLE_LINUX` / `results/`), and `linux_resource_monitor.json` provides the authoritative container-level peak memory, swap, and OOM telemetry.

## 7. Offline Bootstrap Feasibility

Offline bootstrap on Kaggle is feasible **only** if a Kaggle Dataset is pre-uploaded containing:
1. The `uv` standalone binary and a portable CPython 3.12.10 archive (or pre-built relocatable Python 3.12.10),
2. A local wheelhouse downloaded on `manylinux_2_28_x86_64` for the 13 packages in `requirements-lock-linux.txt` (`pip download --only-binary=:all: --python-version 3.12 --platform manylinux_2_28_x86_64`), and
3. `reponeedle_30k.bundle` (`git bundle create`).

With **Internet ON** in Kaggle (the recommended mode), `kaggle_stage4_1_30k.ipynb` provisions Python 3.12.10 via `uv`, clones the port branch, fetches the pinned revisions from GitHub, and installs the hash-verified wheels from PyPI automatically.

## 8. Kaggle Disk Budget and Cleanup Policy (F-06)

| Component | Estimated Peak Footprint | Notes |
| :--- | :--- | :--- |
| Git repo + 3 detached worktrees (`60fbfc0`, `643fa22`, `42b59bb`) | ~80–100 MB | Read-only checkouts |
| `uv` + isolated CPython 3.12.10 | ~120 MB | Installed under `~/.local/share/uv` |
| Python 3.12.10 `venv` (13 locked packages) | ~400 MB | `numpy`, `scipy`, `pydantic-core`, etc. |
| 30K reduced corpus (`pristine` + active `variant_repo`) | ~92 MB | 46 MB × 2 |
| Active SQLite cache + WAL (`variant_cache`) | ~500–600 MB | ~386 MB DB + WAL; cleaned per revision |
| Temporary files (`workdir/tmp`) & raw results | ~100 MB | JSON, Markdown, logs, monitor |
| Final compressed archive (`reponeedle_kaggle_results.tar.gz`) | ~10–15 MB | Preserved even on failed smoke run |
| **Total Peak** | **~1.3–1.5 GiB** | Well within Kaggle's ~20 GiB `/kaggle/working` quota |

- **Backing store vs. quota caveat:** `os.statvfs` / `shutil.disk_usage` on Kaggle `/kaggle/working` reports the host backing filesystem (~2.5 TiB), not the notebook's ~20 GiB quota. `storage_status_linux` explicitly flags `capacity_may_reflect_host_backing_store: true`, and the write/fsync probe verifies only writability, not quota headroom.
- **Stage 7 cost before smoke run:** Stage 7 regenerates the 30,000-file corpus in a temporary directory (~10–25 s, ~46 MB peak, deleted immediately after hashing) before the 300-file smoke run so any cross-platform digest discrepancy is caught before spending ~23 minutes on the smoke run.

## 9. Re-audit #002 Hardening (R2-01 through R2-04)

- **R2-01 (Fail-closed memory qualification):** `memory_status_linux()` and `discover_cgroups()` explicitly classify every cgroup level as `finite`, `unlimited`, `root_no_limit_file`, `missing_expected`, or `malformed`. Any malformed limit, missing expected controller limit, missing finite-level usage, or failed cgroup discovery sets `limit_known=False` / `headroom_known=False` and refuses full qualification without falling back to host-only memory.
- **R2-02 (Resource-monitor integrity):** `LinuxResourceMonitor` records `started_utc`, `ended_utc`, `interval_s`, `samples`, `errors`, `counter_decreases`, `oom_counters_present`, ancestor-level `memory.events`, and `start_snapshot`/`end_snapshot`. `rn30k.py validate()` rejects minimal/stub monitors, zero samples, missing snapshots, missing/malformed/decreasing OOM counters, thread errors, and timestamps disjoint from `run.conditions`.
- **R2-03 (Exact integer byte thresholds):** `rn30k.py preflight()` enforces `total_bytes >= 30 * 1024**3` (`32212254720`) and `available_bytes >= 16 * 1024**3` (`17179869184`) using exact integer byte comparisons (rounded GiB values are for presentation only).
- **R2-04 (Validator completeness):** `rn30k.py validate()` requires `postflight_completed` (`harness_exit_code == 0`), non-empty 2-element `ac_power`, finite non-negative numeric phase fields (`seconds_to_ready_engine`, `peak_rss_bytes`, `peak_committed_bytes`, `available_physical_bytes_at_start`, `max_heartbeat_gap_s`, `waited_for_ac_s`), full 30,000-file workload identity when not in smoke mode, and consistent `platform` metadata without silent Windows fallback.
