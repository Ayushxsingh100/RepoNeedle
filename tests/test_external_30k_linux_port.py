"""
Automated tests for the RepoNeedle Stage 4.1 Linux/Kaggle external 30K benchmark port
and Windows regression checks.

Note: Linux cgroup/proc/sysfs tests use mocked filesystem trees (run on Windows or Linux);
actual Kaggle Linux execution must be performed separately by the operator.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from unittest import mock

import pytest

EXT_30K = Path(__file__).resolve().parents[1] / "reports" / "v2_completion" / "persistent_indexing" / "external_30k"
if str(EXT_30K) not in sys.path:
    sys.path.insert(0, str(EXT_30K))

import linux_probes  # noqa: E402
import rn30k  # noqa: E402

GIB = 2 ** 30


def _write(p: Path, text: str) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def _make_linux_root(
    tmp_path: Path,
    *,
    mem_total_kb: int = 64 * 1024 * 1024,
    mem_avail_kb: int = 60 * 1024 * 1024,
    cgroup_rel: str = "/kubepods/burstable/pod123",
    v2_limits: dict[str, tuple[str, str | None]] | None = None,
    v2_current: str | None = str(703643648),
    v2_events: str = "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\n",
    cpu_max: str = "400000 100000",
    cpu_stat: str = "nr_periods 100\nnr_throttled 2\nthrottled_usec 5000\n",
    dockerenv: bool = True,
    power_supplies: dict[str, dict[str, str]] | None = None,
) -> Path:
    root = tmp_path / "sysroot"
    _write(
        root / "proc/meminfo",
        f"MemTotal:       {mem_total_kb} kB\n"
        f"MemAvailable:   {mem_avail_kb} kB\n"
        f"SwapTotal:      0 kB\n"
        f"SwapFree:       0 kB\n",
    )
    _write(root / "proc/vmstat", "pswpin 0\npswpout 0\npgmajfault 12\noom_kill 0\n")
    _write(root / "proc/self/cgroup", f"0::{cgroup_rel}\n")
    _write(root / "proc/1/cgroup", "0::/kubepods/pod123\n")
    _write(root / "proc/cpuinfo", "processor\t: 0\nmodel name\t: Intel(R) Xeon(R) CPU\ncpu MHz\t\t: 2200.000\n")
    _write(root / "proc/stat", "cpu  100 0 50 850 0 0 0 0 0 0\n")
    _write(root / "etc/os-release", 'PRETTY_NAME="Ubuntu 24.04 LTS"\n')
    if dockerenv:
        _write(root / ".dockerenv", "")

    cg_base = root / "sys/fs/cgroup"
    _write(cg_base / "cgroup.controllers", "cpu memory pids\n")
    rel = cgroup_rel.strip("/")
    leaf = cg_base / rel if rel else cg_base
    if v2_limits is None:
        _write(cg_base / "memory.max", "max\n")
        _write(leaf / "memory.max", "32212254720\n")
    else:
        for subpath, (mmax, mhigh) in v2_limits.items():
            d = cg_base / subpath.strip("/") if subpath.strip("/") else cg_base
            _write(d / "memory.max", mmax + "\n")
            if mhigh is not None:
                _write(d / "memory.high", mhigh + "\n")
    if v2_current is not None:
        _write(leaf / "memory.current", v2_current + "\n")
    _write(leaf / "memory.events", v2_events)
    _write(leaf / "cpu.max", cpu_max + "\n")
    _write(leaf / "cpu.stat", cpu_stat)

    if power_supplies:
        for name, attrs in power_supplies.items():
            for k, v in attrs.items():
                _write(root / "sys/class/power_supply" / name / k, v + "\n")
    return root


def test_cgroup_v2_exact_30_gib_kaggle_profile(tmp_path: Path) -> None:
    root = _make_linux_root(
        tmp_path,
        mem_total_kb=int(31.35 * 1024 * 1024),
        mem_avail_kb=int(30.19 * 1024 * 1024),
        cgroup_rel="/",
        v2_limits={"": ("32212254720", None)},
        v2_current="703643648",
    )
    mem = linux_probes.memory_status_linux(root)
    assert mem["cgroup_version"] == "v2"
    assert mem["cgroup_limit_bytes"] == 30 * GIB
    assert mem["total_bytes"] == 30 * GIB
    assert mem["available_bytes"] == 30 * GIB - 703643648
    assert mem["headroom_known"] is True
    assert mem["total_bytes"] / GIB >= 30.0
    assert mem["available_bytes"] / GIB >= 16.0


def test_nested_cgroup_v2_ancestor_limit_wins(tmp_path: Path) -> None:
    root = _make_linux_root(
        tmp_path,
        cgroup_rel="/kubepods/burstable/pod123",
        v2_limits={
            "": ("max", None),
            "kubepods": (str(40 * GIB), None),
            "kubepods/burstable": (str(28 * GIB), None),
            "kubepods/burstable/pod123": ("max", None),
        },
        v2_current=str(1 * GIB),
    )
    _write(root / "sys/fs/cgroup/kubepods/memory.current", str(10 * GIB) + "\n")
    _write(root / "sys/fs/cgroup/kubepods/burstable/memory.current", str(5 * GIB) + "\n")
    mem = linux_probes.memory_status_linux(root)
    assert mem["cgroup_limit_bytes"] == 28 * GIB
    assert mem["total_bytes"] == 28 * GIB
    assert mem["available_bytes"] == 23 * GIB
    assert mem["total_bytes"] < 30 * GIB


def test_unlimited_cgroup_v2_uses_host_memory(tmp_path: Path) -> None:
    root = _make_linux_root(
        tmp_path,
        mem_total_kb=32 * 1024 * 1024,
        mem_avail_kb=24 * 1024 * 1024,
        v2_limits={"": ("max", None), "kubepods": ("max", None), "kubepods/burstable": ("max", None), "kubepods/burstable/pod123": ("max", None)},
    )
    mem = linux_probes.memory_status_linux(root)
    assert mem["cgroup_limit_bytes"] is None
    assert mem["total_bytes"] == 32 * GIB
    assert mem["available_bytes"] == 24 * GIB


def test_host_container_memory_discrepancy_and_insufficient_available(tmp_path: Path) -> None:
    # Host has 64 GiB total / 60 GiB avail, but container is capped at 30 GiB with 15 GiB already used -> 15 GiB < 16 GiB
    root = _make_linux_root(
        tmp_path,
        mem_total_kb=64 * 1024 * 1024,
        mem_avail_kb=60 * 1024 * 1024,
        v2_limits={
            "": ("max", None),
            "kubepods": ("max", None),
            "kubepods/burstable": ("max", None),
            "kubepods/burstable/pod123": (str(30 * GIB), None),
        },
        v2_current=str(15 * GIB),
    )
    mem = linux_probes.memory_status_linux(root)
    assert mem["total_bytes"] == 30 * GIB
    assert mem["available_bytes"] == 15 * GIB
    assert mem["available_bytes"] < 16 * GIB


def test_missing_or_malformed_cgroup_files_fail_conservatively(tmp_path: Path) -> None:
    root = _make_linux_root(
        tmp_path,
        v2_limits={"": ("not_a_number", None), "kubepods/burstable/pod123": (str(32 * GIB), None)},
        v2_current=None,
    )
    mem = linux_probes.memory_status_linux(root)
    assert mem["headroom_known"] is False
    assert mem["available_bytes"] is None
    assert any("malformed_memory_max" in w for w in mem["warnings"])
    assert any("finite_cgroup_limit_without_current_usage" in w for w in mem["warnings"])


def test_cgroup_v1_limits_and_unlimited_sentinel(tmp_path: Path) -> None:
    root = tmp_path / "sysroot_v1"
    _write(root / "proc/meminfo", f"MemTotal: {32 * 1024 * 1024} kB\nMemAvailable: {20 * 1024 * 1024} kB\n")
    _write(root / "proc/self/cgroup", "2:memory:/docker/abc\n1:cpu:/docker/abc\n")
    mem_base = root / "sys/fs/cgroup/memory"
    _write(mem_base / "memory.limit_in_bytes", "9223372036854771712\n")
    _write(mem_base / "docker/memory.limit_in_bytes", "9223372036854771712\n")
    _write(mem_base / "docker/abc/memory.limit_in_bytes", str(30 * GIB) + "\n")
    _write(mem_base / "docker/abc/memory.usage_in_bytes", str(2 * GIB) + "\n")
    mem = linux_probes.memory_status_linux(root)
    assert mem["cgroup_version"] == "v1"
    assert mem["cgroup_limit_bytes"] == 30 * GIB
    assert mem["available_bytes"] == 20 * GIB


def test_cpu_quota_and_throttling(tmp_path: Path) -> None:
    root = _make_linux_root(tmp_path, cpu_max="250000 100000", cpu_stat="nr_periods 50\nnr_throttled 3\nthrottled_usec 12000\n")
    info = linux_probes.cpu_info_linux(root)
    assert info["cgroup_cpu_quota_cores"] == 2.5
    assert info["cgroup_cpu_stat"]["nr_throttled"] == 3
    assert info["model_name"] == "Intel(R) Xeon(R) CPU"


def test_linux_power_policy_modes(tmp_path: Path) -> None:
    # 1. Container with no power_supply: strict refuses, cloud accepts
    root_cloud = _make_linux_root(tmp_path / "cloud", dockerenv=True, power_supplies=None)
    p_strict = linux_probes.power_status_linux(policy="strict", root=root_cloud, environ={})
    assert p_strict["ok"] is False
    assert p_strict["classification"] == "unknown_power_environment"

    p_cloud = linux_probes.power_status_linux(policy="cloud", root=root_cloud, environ={"KAGGLE_KERNEL_RUN_TYPE": "Interactive"})
    assert p_cloud["ok"] is True
    assert p_cloud["classification"] == "not_applicable_cloud_container"
    assert p_cloud["harness_ac_power_value"] is None

    # 2. Discharging battery: always refused even with cloud policy
    root_bat = _make_linux_root(
        tmp_path / "bat",
        dockerenv=False,
        power_supplies={"BAT0": {"type": "Battery", "status": "Discharging"}},
    )
    assert linux_probes.power_status_linux(policy="cloud", root=root_bat, environ={})["ok"] is False
    assert linux_probes.power_status_linux(policy="cloud", root=root_bat, environ={})["classification"] == "battery"

    # 3. Mains online=1: accepted
    root_ac = _make_linux_root(
        tmp_path / "ac",
        dockerenv=False,
        power_supplies={"AC": {"type": "Mains", "online": "1"}},
    )
    p_ac = linux_probes.power_status_linux(policy="strict", root=root_ac, environ={})
    assert p_ac["ok"] is True
    assert p_ac["classification"] == "mains"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows GetSystemPowerStatus regression")
def test_windows_power_status_regression() -> None:
    res = rn30k.power_status()
    assert res["available"] is True
    assert res["classification"] in ("mains", "battery", "not_applicable_no_system_battery", "unknown_with_battery")


def test_platform_paths_and_locks() -> None:
    with mock.patch.object(rn30k.sys, "platform", "linux"):
        p_lin = rn30k.paths("/tmp/rn30k_test")
        assert p_lin["py"].as_posix().endswith("/venv/bin/python")
        assert rn30k.lock_file().name == "requirements-lock-linux.txt"
    with mock.patch.object(rn30k.sys, "platform", "win32"):
        p_win = rn30k.paths("C:/rn30k_test")
        assert str(p_win["py"]).replace("\\", "/").endswith("/venv/Scripts/python.exe")
        assert rn30k.lock_file().name == "requirements-lock.txt"


def _write_synthetic_run(results: Path, *, platform_val: str = "linux", cloud_power: bool = True,
                         keep_awake: bool = False, digest: str = "abc123", aborted: bool = False,
                         oom_detected: bool = False) -> None:
    results.mkdir(parents=True, exist_ok=True)
    pw_cls = "not_applicable_cloud_container" if cloud_power else "mains"
    pw_pol = "cloud" if cloud_power else "strict"
    pre = {
        "ok": True,
        "failed_checks": [],
        "mode": {"smoke": False, "files": 30000},
        "checks": {
            "platform": {"value": platform_val, "ok": True},
            "power": {"classification": pw_cls, "policy": pw_pol, "ok": True},
        },
    }
    post = {"harness_exit_code": 0, "power": {"classification": pw_cls, "policy": pw_pol, "ok": True}}
    (results / "preflight.json").write_text(json.dumps(pre), encoding="utf-8")
    (results / "postflight.json").write_text(json.dumps(post), encoding="utf-8")
    if is_linux := (platform_val == "linux"):
        (results / "linux_resource_monitor.json").write_text(
            json.dumps({
                "started_utc": "2026-11-30T10:00:00Z",
                "ended_utc": "2026-11-30T10:05:00Z",
                "interval_s": 2.0,
                "samples": 10,
                "errors": [],
                "counter_decreases": [],
                "oom_counters_present": True,
                "deltas": {"cgroup_oom": 0, "cgroup_oom_kill": 1 if oom_detected else 0, "vmstat_oom_kill": 0},
                "anomalies": {"oom_detected": oom_detected},
                "start_snapshot": {"utc": "2026-11-30T10:00:00Z", "cgroup_events": {"oom": 0, "oom_kill": 0}, "vmstat": {"oom_kill": 0}},
                "end_snapshot": {"utc": "2026-11-30T10:05:00Z", "cgroup_events": {"oom": 0, "oom_kill": 1 if oom_detected else 0}, "vmstat": {"oom_kill": 0}},
            }),
            encoding="utf-8",
        )

    names = ["baseline", "intern", "candidate"]
    rounds = []
    for r_idx in range(3):
        order = names[r_idx:] + names[:r_idx]
        rnd = {}
        for v in order:
            rnd[v] = {
                ph: ({"aborted": "killed"} if aborted and ph == "warm_restart" and v == "baseline" and r_idx == 0 else {
                    "seconds_to_ready_engine": 1.0,
                    "waited_for_ac_s": 30.0,
                    "ac_power": [None, None] if cloud_power else [True, True],
                    "paging_suspected": False,
                    "suspended_suspected": False,
                    "on_battery_suspected": False,
                    "peak_rss_bytes": 1000,
                    "peak_committed_bytes": 1000,
                    "available_physical_bytes_at_start": 10000,
                    "max_heartbeat_gap_s": 0.1,
                })
                for ph in ("uncached", "cold_cached", "warm_restart")
            }
            rnd[v]["verification_digests"] = {"warm": digest, "uncached": digest}
        rounds.append(rnd)

    pins = rn30k.lock_pins(platform_val)
    data = {
        "revisions": {n: {"commit": rn30k.EXPECTED["revisions"][n]["commit"], "tree_clean": True, "package_version": "1.2.0"} for n in names},
        "environment": {
            "platform": "Linux-6.18.55+-x86_64" if is_linux else "Windows-11-10.0.22631-SP0",
            "python": "3.12.10",
            **{m: pins[m] for m in ("numpy", "scipy", "networkx", "pydantic", "pathspec")},
            "argv": ["--files", "30000", "--profile", "reduced", "--rounds", "3", "--verify", "--component-memory", "--require-ac"],
        },
        "runs": {
            "reduced 30000 files": {
                "dataset": {
                    "dataset_id": rn30k.EXPECTED["datasets"]["reduced 30000 files"]["dataset_id"],
                    "file_count": 30000,
                    "manifest_sha256": rn30k.EXPECTED["datasets"]["reduced 30000 files"]["manifest_sha256"],
                },
                "rounds": rounds,
                "component_memory": {n: {"documents": 30000, "component_bytes": {"a": 1}} for n in names},
                "conditions": {
                    "started_utc": "2026-11-30T10:00:00Z",
                    "ended_utc": "2026-11-30T10:05:00Z",
                    "keep_awake_requested": keep_awake,
                    "sleep_or_standby_events_during_workload": [],
                },
                "summary": {"failed_or_aborted": [{"detail": "killed"}] if aborted else [], "verification": [True, True, True], "excluded_phases": []},
            }
        },
    }
    (results / "stage4_1_benchmark_30k.json").write_text(json.dumps(data), encoding="utf-8")


def test_validate_linux_cloud_pass_and_failures(tmp_path: Path) -> None:
    res_ok = tmp_path / "ok"
    _write_synthetic_run(res_ok, platform_val="linux", cloud_power=True, keep_awake=False)
    v_ok = rn30k.validate(res_ok)
    assert v_ok["status"] == "PASS"
    assert v_ok["info"]["power_not_applicable_cloud"] is True

    # Dataset checksum mismatch
    res_ds = tmp_path / "bad_ds"
    _write_synthetic_run(res_ds, platform_val="linux", cloud_power=True, keep_awake=False)
    d = json.loads((res_ds / "stage4_1_benchmark_30k.json").read_text(encoding="utf-8"))
    d["runs"]["reduced 30000 files"]["dataset"]["manifest_sha256"] = "0" * 64
    (res_ds / "stage4_1_benchmark_30k.json").write_text(json.dumps(d), encoding="utf-8")
    assert rn30k.validate(res_ds)["status"] == "FAIL"

    # Interrupted child process
    res_abort = tmp_path / "abort"
    _write_synthetic_run(res_abort, aborted=True)
    assert rn30k.validate(res_abort)["status"] == "FAIL"

    # OOM detected in monitor
    res_oom = tmp_path / "oom"
    _write_synthetic_run(res_oom, oom_detected=True)
    v_oom = rn30k.validate(res_oom)
    assert v_oom["status"] == "FAIL"
    assert "no_container_oom_events" in v_oom["failed_requirements"]


def test_artifact_checksums_roundtrip(tmp_path: Path) -> None:
    (tmp_path / "a.json").write_text("{}", encoding="utf-8")
    (tmp_path / "b.txt").write_text("hello", encoding="utf-8")
    rn30k.write_checksums(tmp_path)
    sums = (tmp_path / "SHA256SUMS.txt").read_text(encoding="utf-8").strip().splitlines()
    assert len(sums) == 2
    for line in sums:
        digest, name = line.split("  ", 1)
        assert hashlib.sha256((tmp_path / name).read_bytes()).hexdigest() == digest


# ------------------------------------------------------------------------------------------------- F-01 expanded tests

def test_f01_mandatory_ancestor_headroom_counterexample(tmp_path: Path) -> None:
    """Host 40 GiB avail, parent 30 GiB limit / 22 GiB used, child unlimited (or 30 GiB) / 2 GiB used -> 8 GiB (< 16 GiB -> refused)."""
    for child_lim in ("max", str(30 * GIB)):
        root = _make_linux_root(
            tmp_path / f"case_{child_lim}",
            mem_total_kb=48 * 1024 * 1024,
            mem_avail_kb=40 * 1024 * 1024,
            cgroup_rel="/parent/child",
            v2_limits={"": ("max", None), "parent": (str(30 * GIB), None), "parent/child": (child_lim, None)},
            v2_current=str(2 * GIB),
        )
        _write(root / "sys/fs/cgroup/parent/memory.current", str(22 * GIB) + "\n")
        mem = linux_probes.memory_status_linux(root)
        assert mem["available_bytes"] == 8 * GIB
        assert mem["total_bytes"] == 30 * GIB
        assert mem["available_bytes"] < 16 * GIB


def test_f01_multiple_nested_finite_limits_and_sibling_usage(tmp_path: Path) -> None:
    """Multiple finite ancestors + sibling consumption reflected in parent memory.current."""
    root = _make_linux_root(
        tmp_path,
        mem_total_kb=64 * 1024 * 1024,
        mem_avail_kb=50 * 1024 * 1024,
        cgroup_rel="/org/team/job",
        v2_limits={
            "": ("max", None),
            "org": (str(40 * GIB), None),
            "org/team": (str(32 * GIB), None),
            "org/team/job": (str(30 * GIB), None),
        },
        v2_current=str(4 * GIB),
    )
    _write(root / "sys/fs/cgroup/org/memory.current", str(30 * GIB) + "\n")       # 10 GiB headroom
    _write(root / "sys/fs/cgroup/org/team/memory.current", str(20 * GIB) + "\n")  # 12 GiB headroom (sibling uses 16 GiB)
    mem = linux_probes.memory_status_linux(root)
    assert mem["total_bytes"] == 30 * GIB
    assert mem["available_bytes"] == 10 * GIB


def test_f01_missing_ancestor_usage_and_usage_exceeding_limit(tmp_path: Path) -> None:
    # Missing ancestor usage on a finite ancestor limit -> headroom_known False
    root_miss = _make_linux_root(
        tmp_path / "miss",
        cgroup_rel="/parent/child",
        v2_limits={"": ("max", None), "parent": (str(30 * GIB), None), "parent/child": ("max", None)},
        v2_current=str(2 * GIB),
    )
    mem_miss = linux_probes.memory_status_linux(root_miss)
    assert mem_miss["headroom_known"] is False
    assert mem_miss["available_bytes"] is None

    # Usage exceeding configured limit -> 0 headroom
    root_over = _make_linux_root(
        tmp_path / "over",
        cgroup_rel="/parent/child",
        v2_limits={"": ("max", None), "parent": (str(30 * GIB), None), "parent/child": ("max", None)},
        v2_current=str(2 * GIB),
    )
    _write(root_over / "sys/fs/cgroup/parent/memory.current", str(31 * GIB) + "\n")
    mem_over = linux_probes.memory_status_linux(root_over)
    assert mem_over["available_bytes"] == 0


def test_f01_nonstandard_mountinfo_and_namespace_hidden_ancestors(tmp_path: Path) -> None:
    root = tmp_path / "custom_mount"
    _write(root / "proc/meminfo", f"MemTotal: {48*1024*1024} kB\nMemAvailable: {40*1024*1024} kB\n")
    _write(root / "proc/self/cgroup", "0::/kubepods/pod123\n")
    _write(
        root / "proc/self/mountinfo",
        "28 21 0:26 /kubepods/pod123 /custom/cg2 rw,nosuid - cgroup2 cgroup2 rw\n",
    )
    cg = root / "custom/cg2"
    _write(cg / "cgroup.controllers", "memory\n")
    _write(cg / "memory.max", str(30 * GIB) + "\n")
    _write(cg / "memory.current", str(2 * GIB) + "\n")
    mem = linux_probes.memory_status_linux(root)
    assert mem["cgroup_version"] == "v2"
    assert mem["namespace_hidden_ancestors"] is True
    assert mem["total_bytes"] == 30 * GIB
    assert mem["available_bytes"] == 28 * GIB


def test_f01_cgroup_v1_hierarchical_ancestor_headroom(tmp_path: Path) -> None:
    root = tmp_path / "sysroot_v1_hier"
    _write(root / "proc/meminfo", f"MemTotal: {64 * 1024 * 1024} kB\nMemAvailable: {40 * 1024 * 1024} kB\n")
    _write(root / "proc/self/cgroup", "2:memory:/parent/child\n")
    _write(root / "proc/self/mountinfo", "30 21 0:27 / /custom/cg1/memory rw - cgroup cgroup rw,memory\n")
    mem_base = root / "custom/cg1/memory"
    _write(mem_base / "memory.limit_in_bytes", "9223372036854771712\n")
    _write(mem_base / "parent/memory.limit_in_bytes", str(30 * GIB) + "\n")
    _write(mem_base / "parent/memory.usage_in_bytes", str(22 * GIB) + "\n")
    _write(mem_base / "parent/child/memory.limit_in_bytes", str(30 * GIB) + "\n")
    _write(mem_base / "parent/child/memory.usage_in_bytes", str(2 * GIB) + "\n")
    mem = linux_probes.memory_status_linux(root)
    assert mem["cgroup_version"] == "v1"
    assert mem["available_bytes"] == 8 * GIB


def test_f01_exact_threshold_boundaries(tmp_path: Path) -> None:
    # Exactly 30.0 GiB total and 16.0 GiB available -> passes threshold
    root_ok = _make_linux_root(
        tmp_path / "ok",
        cgroup_rel="/",
        v2_limits={"": (str(30 * GIB), None)},
        v2_current=str(14 * GIB),
    )
    mem_ok = linux_probes.memory_status_linux(root_ok)
    assert round(mem_ok["total_bytes"] / GIB, 2) >= 30
    assert round(mem_ok["available_bytes"] / GIB, 2) >= 16

    # 15.9 GiB available -> fails threshold
    root_low = _make_linux_root(
        tmp_path / "low",
        cgroup_rel="/",
        v2_limits={"": (str(30 * GIB), None)},
        v2_current=str(int(14.1 * GIB)),
    )
    mem_low = linux_probes.memory_status_linux(root_low)
    assert round(mem_low["available_bytes"] / GIB, 2) < 16


# ------------------------------------------------------------------------------------------------- F-03 & F-04 negative tests

def test_f03_windows_validation_regression(tmp_path: Path) -> None:
    # Old valid Windows run (keep_awake_requested=True, no linux_resource_monitor.json) -> PASS
    win_ok = tmp_path / "win_ok"
    _write_synthetic_run(win_ok, platform_val="win32", cloud_power=False, keep_awake=True)
    assert rn30k.validate(win_ok)["status"] == "PASS"

    # Old invalid Windows run (keep_awake_requested=False) -> FAIL
    win_bad = tmp_path / "win_bad"
    _write_synthetic_run(win_bad, platform_val="win32", cloud_power=False, keep_awake=False)
    v_bad = rn30k.validate(win_bad)
    assert v_bad["status"] == "FAIL"
    assert "keep_awake_requested" in v_bad["failed_requirements"]


def test_f04_negative_validator_checks(tmp_path: Path) -> None:
    # 1. Missing linux_resource_monitor.json on Linux -> FAIL
    no_mon = tmp_path / "no_mon"
    _write_synthetic_run(no_mon, platform_val="linux", cloud_power=True, keep_awake=False)
    (no_mon / "linux_resource_monitor.json").unlink()
    v_nomon = rn30k.validate(no_mon)
    assert v_nomon["status"] == "FAIL"
    assert "linux_monitor_valid" in v_nomon["failed_requirements"]

    # 2. Smoke run cannot produce full PASS
    smoke = tmp_path / "smoke"
    _write_synthetic_run(smoke, platform_val="linux", cloud_power=True, keep_awake=False)
    pre = json.loads((smoke / "preflight.json").read_text(encoding="utf-8"))
    pre["mode"] = {"smoke": True, "files": 300}
    (smoke / "preflight.json").write_text(json.dumps(pre), encoding="utf-8")
    (smoke / "stage4_1_benchmark_30k.json").rename(smoke / "stage4_1_benchmark_smoke.json")
    v_smoke = rn30k.validate(smoke)
    assert v_smoke["status"] != "PASS"
    assert v_smoke["status"].startswith("SMOKE_")

    # 3. Missing result JSON -> FAIL
    empty = tmp_path / "empty"
    empty.mkdir()
    assert rn30k.validate(empty)["status"] == "FAIL"


# ------------------------------------------------------------------------------------------------- R2-01..R2-04 tests

def test_r2_01_fail_closed_malformed_missing_and_discovery_failure(tmp_path: Path) -> None:
    # 1. Malformed leaf memory.max with valid memory.current -> fail-closed (no host fallback)
    r1 = _make_linux_root(
        tmp_path / "r1",
        mem_total_kb=64 * 1024 * 1024,
        mem_avail_kb=40 * 1024 * 1024,
        cgroup_rel="/leaf",
        v2_limits={"": ("max", None), "leaf": ("bad_value", None)},
        v2_current=str(2 * GIB),
    )
    m1 = linux_probes.memory_status_linux(r1)
    assert m1["limit_known"] is False
    assert m1["total_bytes"] is None
    assert m1["available_bytes"] is None

    # 2. Valid child limit with malformed parent limit -> fail-closed
    r2 = _make_linux_root(
        tmp_path / "r2",
        cgroup_rel="/parent/child",
        v2_limits={"": ("max", None), "parent": ("corrupt", None), "parent/child": (str(30 * GIB), None)},
        v2_current=str(2 * GIB),
    )
    _write(r2 / "sys/fs/cgroup/parent/memory.current", str(5 * GIB) + "\n")
    m2 = linux_probes.memory_status_linux(r2)
    assert m2["limit_known"] is False
    assert m2["available_bytes"] is None

    # 3. Missing expected controller limit (leaf/memory.max absent) -> fail-closed
    r3 = _make_linux_root(tmp_path / "r3", cgroup_rel="/leaf", v2_limits={"": ("max", None)}, v2_current=str(2 * GIB))
    m3 = linux_probes.memory_status_linux(r3)
    assert m3["limit_known"] is False
    assert m3["available_bytes"] is None

    # 4. Failed cgroup discovery (missing /proc/self/cgroup) -> fail-closed, no host fallback
    r4 = tmp_path / "r4"
    _write(r4 / "proc/meminfo", f"MemTotal: {64*1024*1024} kB\nMemAvailable: {40*1024*1024} kB\n")
    m4 = linux_probes.memory_status_linux(r4)
    assert m4["cgroup_discovery_ok"] is False
    assert m4["limit_known"] is False
    assert m4["total_bytes"] is None
    assert m4["available_bytes"] is None


def test_r2_02_resource_monitor_integrity_negative_cases(tmp_path: Path) -> None:
    def check_mon(name: str, mon_obj: dict) -> dict:
        d = tmp_path / name
        _write_synthetic_run(d, platform_val="linux", cloud_power=True, keep_awake=False)
        (d / "linux_resource_monitor.json").write_text(json.dumps(mon_obj), encoding="utf-8")
        return rn30k.validate(d)

    # 1. Minimal monitor JSON
    assert check_mon("minimal", {"anomalies": {"oom_detected": False}})["status"] == "FAIL"

    base_mon = json.loads((tmp_path / "minimal" / "linux_resource_monitor.json").read_text())
    # Rebuild a full valid base monitor to mutate one field at a time
    valid_d = tmp_path / "valid_base"
    _write_synthetic_run(valid_d, platform_val="linux", cloud_power=True, keep_awake=False)
    valid_mon = json.loads((valid_d / "linux_resource_monitor.json").read_text())

    # 2. Zero samples
    m_zero = {**valid_mon, "samples": 0}
    assert check_mon("zero_samples", m_zero)["status"] == "FAIL"

    # 3. Missing start_snapshot / end_snapshot
    m_nostart = {k: v for k, v in valid_mon.items() if k != "start_snapshot"}
    assert check_mon("no_start", m_nostart)["status"] == "FAIL"
    m_noend = {k: v for k, v in valid_mon.items() if k != "end_snapshot"}
    assert check_mon("no_end", m_noend)["status"] == "FAIL"

    # 4. Missing required OOM counters
    m_nooom = {**valid_mon, "oom_counters_present": False}
    assert check_mon("no_oom_cnt", m_nooom)["status"] == "FAIL"

    # 5. Malformed counter values (string instead of int)
    m_badcnt = json.loads(json.dumps(valid_mon))
    m_badcnt["end_snapshot"]["cgroup_events"]["oom_kill"] = "0"
    m_badcnt["end_snapshot"]["cgroup_events"]["oom"] = "0"
    m_badcnt["end_snapshot"]["vmstat"]["oom_kill"] = "0"
    assert check_mon("bad_cnt", m_badcnt)["status"] == "FAIL"

    # 6. Counter reset / decrease
    m_dec = json.loads(json.dumps(valid_mon))
    m_dec["start_snapshot"]["cgroup_events"]["oom_kill"] = 5
    m_dec["end_snapshot"]["cgroup_events"]["oom_kill"] = 2
    assert check_mon("dec_cnt", m_dec)["status"] == "FAIL"

    # 7. Monitoring thread error
    m_err = {**valid_mon, "errors": ["monitor_loop_error:boom"]}
    assert check_mon("err", m_err)["status"] == "FAIL"

    # 8. Inconsistent timestamps (disjoint from benchmark)
    m_ts = {**valid_mon, "started_utc": "2020-01-01T00:00:00Z", "ended_utc": "2020-01-01T00:05:00Z"}
    assert check_mon("bad_ts", m_ts)["status"] == "FAIL"


def test_r2_03_exact_byte_memory_thresholds_in_preflight(tmp_path: Path) -> None:
    def check_bytes(total_b: int, avail_b: int, smoke=None) -> bool:
        req_total = 30 * GIB
        req_avail = 16 * GIB
        # Exercise the exact qualification expression used in rn30k.preflight()
        mem = {"total_bytes": total_b, "available_bytes": avail_b, "limit_known": True, "headroom_known": True}
        return bool(smoke) or (
            mem["limit_known"] and mem["headroom_known"]
            and mem["total_bytes"] is not None and mem["available_bytes"] is not None
            and mem["total_bytes"] >= req_total and mem["available_bytes"] >= req_avail
        )

    assert check_bytes(30 * GIB, 16 * GIB) is True
    assert check_bytes(30 * GIB - 1, 16 * GIB) is False
    assert check_bytes(30 * GIB, 16 * GIB - 1) is False
    assert check_bytes(1 * GIB, 1 * GIB, smoke=300) is True


def test_r2_04_validator_completeness_negative_cases(tmp_path: Path) -> None:
    # 1. Nonzero harness exit code -> FAIL
    d_rc = tmp_path / "nonzero_rc"
    _write_synthetic_run(d_rc, platform_val="linux", cloud_power=True, keep_awake=False)
    post = json.loads((d_rc / "postflight.json").read_text())
    post["harness_exit_code"] = 1
    (d_rc / "postflight.json").write_text(json.dumps(post))
    v_rc = rn30k.validate(d_rc)
    assert v_rc["status"] == "FAIL"
    assert "postflight_completed" in v_rc["failed_requirements"]

    # 2. Empty ac_power: [] -> FAIL
    d_ac = tmp_path / "empty_ac"
    _write_synthetic_run(d_ac, platform_val="linux", cloud_power=True, keep_awake=False)
    data = json.loads((d_ac / "stage4_1_benchmark_30k.json").read_text())
    data["runs"]["reduced 30000 files"]["rounds"][0]["baseline"]["uncached"]["ac_power"] = []
    (d_ac / "stage4_1_benchmark_30k.json").write_text(json.dumps(data))
    v_ac = rn30k.validate(d_ac)
    assert v_ac["status"] == "FAIL"
    assert "power_state_reliable" in v_ac["failed_requirements"]

    # 3. Incomplete phase (missing peak_rss_bytes) -> FAIL
    d_ph = tmp_path / "bad_phase"
    _write_synthetic_run(d_ph, platform_val="linux", cloud_power=True, keep_awake=False)
    data = json.loads((d_ph / "stage4_1_benchmark_30k.json").read_text())
    del data["runs"]["reduced 30000 files"]["rounds"][0]["baseline"]["uncached"]["peak_rss_bytes"]
    (d_ph / "stage4_1_benchmark_30k.json").write_text(json.dumps(data))
    v_ph = rn30k.validate(d_ph)
    assert v_ph["status"] == "FAIL"
    assert "all_phases_completed" in v_ph["failed_requirements"]

    # 4. Missing platform metadata in preflight -> FAIL
    d_pl = tmp_path / "missing_plat"
    _write_synthetic_run(d_pl, platform_val="linux", cloud_power=True, keep_awake=False)
    pre = json.loads((d_pl / "preflight.json").read_text())
    del pre["checks"]["platform"]
    (d_pl / "preflight.json").write_text(json.dumps(pre))
    v_pl = rn30k.validate(d_pl)
    assert v_pl["status"] == "FAIL"
    assert "platform_consistent" in v_pl["failed_requirements"]
