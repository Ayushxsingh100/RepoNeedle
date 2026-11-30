"""
Cross-platform Linux / container qualification, power-policy, and resource-monitoring probes
for the RepoNeedle Stage 4.1 external 30K benchmark.

All filesystem-reading functions accept an optional ``root: Path = Path("/")`` parameter
so that cgroup v1/v2 hierarchies, /proc, and /sys can be unit-tested deterministically
without modifying host state (including on Windows).
"""

from __future__ import annotations

import datetime
import os
import platform
import shutil
import threading
import time
from pathlib import Path
from typing import Any

# Cgroup v1 uses a large sentinel (typically PAGE_COUNTER_MAX * PAGE_SIZE, ~2^63) for unlimited.
CGROUP_V1_UNLIMITED_THRESHOLD = 1 << 60


def _utc() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None


def _parse_int(raw: str | None) -> int | None:
    if raw is None or raw == "" or raw == "max":
        return None
    try:
        val = int(raw)
        return val if val >= 0 else None
    except ValueError:
        return None


def _parse_kv_int(raw: str | None) -> dict[str, int]:
    out: dict[str, int] = {}
    if not raw:
        return out
    for line in raw.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2:
            val = _parse_int(parts[1])
            if val is not None:
                out[parts[0]] = val
    return out


def _parse_psi(raw: str | None) -> dict[str, dict[str, float | int]]:
    """Parse Linux PSI file (e.g. memory.pressure): ``some avg10=0.00 avg60=0.00 avg300=0.00 total=0``."""
    out: dict[str, dict[str, float | int]] = {}
    if not raw:
        return out
    for line in raw.splitlines():
        parts = line.strip().split()
        if not parts:
            continue
        kind = parts[0]
        entry: dict[str, float | int] = {}
        for tok in parts[1:]:
            if "=" in tok:
                k, v = tok.split("=", 1)
                try:
                    entry[k] = int(v) if k == "total" else float(v)
                except ValueError:
                    pass
        if entry:
            out[kind] = entry
    return out


# ------------------------------------------------------------------------------------------------- cgroup discovery

def parse_proc_cgroup(raw: str | None) -> dict[str, str]:
    """Return mapping of cgroup controller key (``'v2'`` for ``0::...``, or controller name) -> relative path."""
    mapping: dict[str, str] = {}
    if not raw:
        return mapping
    for line in raw.splitlines():
        parts = line.strip().split(":", 2)
        if len(parts) != 3:
            continue
        _hid, controllers, rel_path = parts
        rel = rel_path.lstrip("/")
        if controllers == "":
            mapping["v2"] = rel
        else:
            for ctrl in controllers.split(","):
                if ctrl:
                    mapping[ctrl] = rel
    return mapping


def _ancestor_dirs(base: Path, rel_path: str) -> list[Path]:
    """Return [leaf, ..., base] from process cgroup dir up to controller mount root."""
    rel = Path(rel_path.strip("/")) if rel_path.strip("/") else Path(".")
    leaf = (base / rel) if rel != Path(".") else base
    dirs: list[Path] = []
    cur = leaf
    base_resolved = base
    while True:
        dirs.append(cur)
        if cur == base_resolved:
            break
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    return dirs


def parse_mountinfo(raw: str | None) -> dict[str, Any]:
    """Parse /proc/self/mountinfo for cgroup2 and cgroup v1 controller mount points."""
    v2_mount: dict[str, str] | None = None
    v1_mounts: dict[str, dict[str, str]] = {}
    if not raw:
        return {"v2": None, "v1": v1_mounts}
    for line in raw.splitlines():
        if " - " not in line:
            continue
        left, right = line.split(" - ", 1)
        lparts = left.split()
        rparts = right.split()
        if len(lparts) < 5 or len(rparts) < 3:
            continue
        cg_root = lparts[3]
        mount_point = lparts[4]
        fs_type = rparts[0]
        super_opts = rparts[2].split(",")
        if fs_type == "cgroup2" and v2_mount is None:
            v2_mount = {"mount_point": mount_point, "mount_root": cg_root}
        elif fs_type == "cgroup":
            for opt in super_opts:
                if opt in ("memory", "cpu", "cpuacct"):
                    v1_mounts.setdefault(opt, {"mount_point": mount_point, "mount_root": cg_root})
    return {"v2": v2_mount, "v1": v1_mounts}


def _mount_relative_path(proc_rel: str, mount_root: str) -> tuple[str, bool]:
    """Adjust /proc/self/cgroup relative path against mountinfo root; detect namespace-hidden ancestors."""
    p = proc_rel.strip("/")
    mr = mount_root.strip("/")
    if not mr:
        return p, False
    if p == mr:
        return "", True
    if p.startswith(mr + "/"):
        return p[len(mr) + 1:], True
    return p, True


def discover_cgroups(root: Path = Path("/")) -> dict[str, Any]:
    """Discover cgroup v2 and/or v1 hierarchy paths using /proc/self/mountinfo and /proc/self/cgroup."""
    cgroup_raw = _read_text(root / "proc/self/cgroup")
    parsed = parse_proc_cgroup(cgroup_raw)
    mountinfo_raw = _read_text(root / "proc/self/mountinfo")
    mounts = parse_mountinfo(mountinfo_raw)

    # Cgroup v2
    if mounts["v2"] is not None:
        v2_mp = mounts["v2"]["mount_point"].lstrip("/")
        v2_base = root / v2_mp if v2_mp else root
        v2_mr = mounts["v2"]["mount_root"]
    else:
        v2_base = root / "sys/fs/cgroup"
        v2_mr = "/"

    v2_present = "v2" in parsed and ((v2_base / "cgroup.controllers").exists() or (v2_base / "memory.max").exists())
    v2_raw_rel = parsed.get("v2", "")
    v2_rel, v2_ns_hidden = _mount_relative_path(v2_raw_rel, v2_mr) if v2_present else ("", False)
    v2_ancestors = _ancestor_dirs(v2_base, v2_rel) if v2_present else []

    # Cgroup v1 memory
    v1_mem_info = mounts["v1"].get("memory")
    if v1_mem_info is not None:
        v1_mem_base = root / v1_mem_info["mount_point"].lstrip("/")
        v1_mem_mr = v1_mem_info["mount_root"]
    else:
        v1_mem_base = root / "sys/fs/cgroup/memory"
        v1_mem_mr = "/"
    v1_mem_present = "memory" in parsed and v1_mem_base.exists()
    v1_mem_raw_rel = parsed.get("memory", "")
    v1_mem_rel, v1_mem_ns_hidden = _mount_relative_path(v1_mem_raw_rel, v1_mem_mr) if v1_mem_present else ("", False)
    v1_mem_ancestors = _ancestor_dirs(v1_mem_base, v1_mem_rel) if v1_mem_present else []

    # Cgroup v1 cpu
    v1_cpu_info = mounts["v1"].get("cpu") or mounts["v1"].get("cpuacct")
    if v1_cpu_info is not None:
        v1_cpu_base = root / v1_cpu_info["mount_point"].lstrip("/")
        v1_cpu_mr = v1_cpu_info["mount_root"]
    else:
        v1_cpu_base = root / "sys/fs/cgroup/cpu"
        if not v1_cpu_base.exists() and (root / "sys/fs/cgroup/cpu,cpuacct").exists():
            v1_cpu_base = root / "sys/fs/cgroup/cpu,cpuacct"
        v1_cpu_mr = "/"
    v1_cpu_raw_rel = parsed.get("cpu") or parsed.get("cpuacct") or ""
    v1_cpu_present = ("cpu" in parsed or "cpuacct" in parsed) and v1_cpu_base.exists()
    v1_cpu_rel, v1_cpu_ns_hidden = _mount_relative_path(v1_cpu_raw_rel, v1_cpu_mr) if v1_cpu_present else ("", False)
    v1_cpu_ancestors = _ancestor_dirs(v1_cpu_base, v1_cpu_rel) if v1_cpu_present else []

    discovery_ok = bool(cgroup_raw is not None and parsed and (v2_present or v1_mem_present))
    discovery_error = None
    if cgroup_raw is None:
        discovery_error = "missing_or_unreadable_proc_self_cgroup"
    elif not parsed:
        discovery_error = "empty_or_malformed_proc_self_cgroup"
    elif not (v2_present or v1_mem_present):
        discovery_error = "no_cgroup_v2_or_v1_memory_controller_found"

    return {
        "raw": cgroup_raw,
        "parsed": parsed,
        "mountinfo_present": mountinfo_raw is not None,
        "cgroup_discovery_ok": discovery_ok,
        "discovery_error": discovery_error,
        "v2_present": v2_present,
        "v2_mount_point": str(v2_base),
        "v2_rel_path": "/" + v2_raw_rel if v2_present else None,
        "v2_namespace_hidden_ancestors": v2_ns_hidden,
        "v2_ancestors": v2_ancestors,
        "v1_memory_present": v1_mem_present,
        "v1_memory_mount_point": str(v1_mem_base),
        "v1_memory_rel_path": "/" + v1_mem_raw_rel if v1_mem_present else None,
        "v1_memory_namespace_hidden_ancestors": v1_mem_ns_hidden,
        "v1_memory_ancestors": v1_mem_ancestors,
        "v1_cpu_present": v1_cpu_present,
        "v1_cpu_mount_point": str(v1_cpu_base),
        "v1_cpu_rel_path": "/" + v1_cpu_raw_rel if v1_cpu_present else None,
        "v1_cpu_namespace_hidden_ancestors": v1_cpu_ns_hidden,
        "v1_cpu_ancestors": v1_cpu_ancestors,
    }


# ------------------------------------------------------------------------------------------------- memory

def _read_proc_meminfo(root: Path) -> dict[str, int]:
    raw = _read_text(root / "proc/meminfo")
    out: dict[str, int] = {}
    if not raw:
        return out
    for line in raw.splitlines():
        if ":" not in line:
            continue
        k, rest = line.split(":", 1)
        parts = rest.strip().split()
        if not parts:
            continue
        val = _parse_int(parts[0])
        if val is None:
            continue
        unit = parts[1].lower() if len(parts) > 1 else ""
        out[k.strip()] = val * 1024 if unit == "kb" else val
    return out


def _read_proc_vmstat(root: Path) -> dict[str, int]:
    raw = _read_text(root / "proc/vmstat")
    wanted = {"pswpin", "pswpout", "pgmajfault", "pgfault", "oom_kill"}
    out: dict[str, int] = {}
    if not raw:
        return out
    for line in raw.splitlines():
        parts = line.strip().split()
        if len(parts) == 2 and parts[0] in wanted:
            v = _parse_int(parts[1])
            if v is not None:
                out[parts[0]] = v
    return out


def memory_status_linux(root: Path = Path("/")) -> dict[str, Any]:
    """Container-aware Linux memory qualification supporting cgroup v2 and v1 ancestor limits."""
    meminfo = _read_proc_meminfo(root)
    vmstat = _read_proc_vmstat(root)
    cg = discover_cgroups(root)
    warnings: list[str] = []

    host_total = meminfo.get("MemTotal")
    host_avail = meminfo.get("MemAvailable")
    if host_total is None or host_avail is None:
        warnings.append("missing_or_malformed_proc_meminfo")

    swap_total = meminfo.get("SwapTotal", 0)
    swap_free = meminfo.get("SwapFree", 0)

    cgroup_version = None
    eff_limit: int | None = None
    eff_high: int | None = None
    cg_current: int | None = None
    cg_peak: int | None = None
    cg_swap_max: int | None = None
    cg_swap_current: int | None = None
    cg_events: dict[str, int] = {}
    cg_stat: dict[str, int] = {}
    cg_psi: dict[str, Any] = {}
    ancestor_limits: list[dict[str, Any]] = []

    limit_known = bool(cg.get("cgroup_discovery_ok"))
    headroom_known = bool(cg.get("cgroup_discovery_ok"))
    headroom_candidates: list[int] = []
    namespace_hidden = False
    if not cg.get("cgroup_discovery_ok"):
        warnings.append(cg.get("discovery_error") or "cgroup_discovery_failed")

    if cg["v2_present"]:
        cgroup_version = "v2"
        namespace_hidden = cg["v2_namespace_hidden_ancestors"]
        v2_base_dir = cg["v2_ancestors"][-1]
        finite_limits: list[int] = []
        finite_highs: list[int] = []
        for d in cg["v2_ancestors"]:
            raw_max = _read_text(d / "memory.max")
            raw_high = _read_text(d / "memory.high")
            raw_cur = _read_text(d / "memory.current")
            lim = _parse_int(raw_max)
            high = _parse_int(raw_high)
            cur = _parse_int(raw_cur)
            if raw_max == "max":
                limit_status = "unlimited"
            elif lim is not None:
                limit_status = "finite"
            elif raw_max is None:
                if d == v2_base_dir and len(cg["v2_ancestors"]) > 1:
                    limit_status = "root_no_limit_file"
                else:
                    limit_status = "missing_expected"
                    limit_known = False
                    headroom_known = False
                    warnings.append(f"missing_expected_memory_max:{d.name or '/'}")
            else:
                limit_status = "malformed"
                limit_known = False
                headroom_known = False
                warnings.append(f"malformed_memory_max:{d.name or '/'}={raw_max!r}")

            if raw_cur is not None and cur is None:
                warnings.append(f"malformed_memory_current:{d.name or '/'}={raw_cur!r}")
            if lim is not None:
                finite_limits.append(lim)
                if cur is None:
                    headroom_known = False
                    warnings.append(f"finite_cgroup_limit_without_current_usage:{d.name or '/'}")
                    lvl_headroom = None
                else:
                    lvl_headroom = max(0, lim - cur)
                    headroom_candidates.append(lvl_headroom)
            else:
                lvl_headroom = None
            if high is not None:
                finite_highs.append(high)
            ancestor_limits.append({
                "path": d.name or "/",
                "limit_status": limit_status,
                "memory_max": raw_max,
                "memory_high": raw_high,
                "current_bytes": cur,
                "headroom_bytes": lvl_headroom,
            })
        eff_limit = min(finite_limits) if finite_limits else None
        eff_high = min(finite_highs) if finite_highs else None

        leaf = cg["v2_ancestors"][0]
        cg_current = ancestor_limits[0]["current_bytes"]
        cg_peak = _parse_int(_read_text(leaf / "memory.peak"))
        cg_swap_max = _parse_int(_read_text(leaf / "memory.swap.max"))
        cg_swap_current = _parse_int(_read_text(leaf / "memory.swap.current"))
        cg_events = _parse_kv_int(_read_text(leaf / "memory.events"))
        cg_stat_all = _parse_kv_int(_read_text(leaf / "memory.stat"))
        cg_stat = {k: cg_stat_all[k] for k in ("anon", "file", "kernel", "slab", "pgfault", "pgmajfault") if k in cg_stat_all}
        cg_psi = _parse_psi(_read_text(leaf / "memory.pressure"))

    elif cg["v1_memory_present"]:
        cgroup_version = "v1"
        namespace_hidden = cg["v1_memory_namespace_hidden_ancestors"]
        finite_limits = []
        for d in cg["v1_memory_ancestors"]:
            raw_lim = _read_text(d / "memory.limit_in_bytes")
            raw_cur = _read_text(d / "memory.usage_in_bytes")
            lim = _parse_int(raw_lim)
            cur = _parse_int(raw_cur)
            if raw_lim is None:
                limit_status = "missing_expected"
                limit_known = False
                headroom_known = False
                warnings.append(f"missing_expected_v1_memory_limit:{d.name or '/'}")
            elif lim is None:
                limit_status = "malformed"
                limit_known = False
                headroom_known = False
                warnings.append(f"malformed_v1_memory_limit:{d.name or '/'}={raw_lim!r}")
            elif lim >= CGROUP_V1_UNLIMITED_THRESHOLD:
                limit_status = "unlimited"
            else:
                limit_status = "finite"

            if raw_cur is not None and cur is None:
                warnings.append(f"malformed_v1_memory_usage:{d.name or '/'}={raw_cur!r}")
            is_finite = limit_status == "finite" and lim is not None
            if is_finite:
                finite_limits.append(lim)
                if cur is None:
                    headroom_known = False
                    warnings.append(f"finite_v1_cgroup_limit_without_usage:{d.name or '/'}")
                    lvl_headroom = None
                else:
                    lvl_headroom = max(0, lim - cur)
                    headroom_candidates.append(lvl_headroom)
            else:
                lvl_headroom = None
            ancestor_limits.append({
                "path": d.name or "/",
                "limit_status": limit_status,
                "memory_limit_in_bytes": raw_lim,
                "current_bytes": cur,
                "headroom_bytes": lvl_headroom,
            })
        eff_limit = min(finite_limits) if finite_limits else None

        leaf = cg["v1_memory_ancestors"][0]
        cg_current = ancestor_limits[0]["current_bytes"]
        cg_peak = _parse_int(_read_text(leaf / "memory.max_usage_in_bytes"))
        cg_events = _parse_kv_int(_read_text(leaf / "memory.oom_control"))
        cg_stat_all = _parse_kv_int(_read_text(leaf / "memory.stat"))
        cg_stat = {k: cg_stat_all[k] for k in ("rss", "cache", "swap", "pgfault", "pgmajfault") if k in cg_stat_all}

    # Effective total and conservative available memory across host + every finite cgroup ancestor
    if host_total is None or host_avail is None or not limit_known:
        eff_total = None
        eff_avail = None
        headroom_known = False
    elif eff_limit is not None:
        eff_total = min(host_total, eff_limit)
        if not headroom_known or not headroom_candidates:
            eff_avail = None
            headroom_known = False
        else:
            eff_avail = min(host_avail, *headroom_candidates)
    elif not headroom_known:
        eff_total = host_total
        eff_avail = None
    else:
        eff_total = host_total
        eff_avail = host_avail

    return {
        "platform": "linux",
        "cgroup_version": cgroup_version,
        "cgroup_discovery_ok": cg.get("cgroup_discovery_ok"),
        "cgroup_rel_path": cg["v2_rel_path"] or cg["v1_memory_rel_path"],
        "namespace_hidden_ancestors": namespace_hidden,
        "total_bytes": eff_total,
        "available_bytes": eff_avail,
        "limit_known": limit_known,
        "headroom_known": headroom_known,
        "host_total_bytes": host_total,
        "host_available_bytes": host_avail,
        "host_committed_as_bytes": meminfo.get("Committed_AS"),
        "host_commit_limit_bytes": meminfo.get("CommitLimit"),
        "swap_total_bytes": swap_total,
        "swap_free_bytes": swap_free,
        "swap_used_bytes": max(0, swap_total - swap_free),
        "cgroup_limit_bytes": eff_limit,
        "cgroup_high_bytes": eff_high,
        "cgroup_current_bytes": cg_current,
        "cgroup_peak_bytes": cg_peak,
        "cgroup_swap_max_bytes": cg_swap_max,
        "cgroup_swap_current_bytes": cg_swap_current,
        "cgroup_events": cg_events,
        "cgroup_stat": cg_stat,
        "memory_pressure_psi": cg_psi,
        "vmstat": vmstat,
        "ancestor_limits": ancestor_limits,
        "warnings": warnings,
    }


# ------------------------------------------------------------------------------------------------- CPU

def cpu_info_linux(root: Path = Path("/")) -> dict[str, Any]:
    """Inspect CPU model, architecture, affinity, cgroup quota, and throttling statistics."""
    cpuinfo_raw = _read_text(root / "proc/cpuinfo") or ""
    model_name = None
    mhz_values: list[float] = []
    for line in cpuinfo_raw.splitlines():
        if ":" not in line:
            continue
        k, v = (p.strip() for p in line.split(":", 1))
        if k == "model name" and model_name is None:
            model_name = v
        elif k == "cpu MHz":
            try:
                mhz_values.append(float(v))
            except ValueError:
                pass

    affinity: list[int] | None = None
    if hasattr(os, "sched_getaffinity"):
        try:
            affinity = sorted(os.sched_getaffinity(0))
        except OSError:
            affinity = None

    cg = discover_cgroups(root)
    quota_cores: float | None = None
    cpu_stat: dict[str, int] = {}
    cpu_quota_raw: list[dict[str, Any]] = []

    if cg["v2_present"]:
        ratios: list[float] = []
        for d in cg["v2_ancestors"]:
            raw_max = _read_text(d / "cpu.max")
            if raw_max:
                parts = raw_max.split()
                cpu_quota_raw.append({"path": d.name or "/", "cpu_max": raw_max})
                if len(parts) == 2 and parts[0] != "max":
                    q, p = _parse_int(parts[0]), _parse_int(parts[1])
                    if q is not None and p is not None and p > 0:
                        ratios.append(q / p)
        quota_cores = round(min(ratios), 3) if ratios else None
        cpu_stat = _parse_kv_int(_read_text(cg["v2_ancestors"][0] / "cpu.stat"))

    elif cg["v1_cpu_present"]:
        ratios = []
        for d in cg["v1_cpu_ancestors"]:
            q_raw = _read_text(d / "cpu.cfs_quota_us")
            p_raw = _read_text(d / "cpu.cfs_period_us")
            q, p = _parse_int(q_raw), _parse_int(p_raw)
            cpu_quota_raw.append({"path": d.name or "/", "cfs_quota_us": q_raw, "cfs_period_us": p_raw})
            if q is not None and p is not None and p > 0:
                ratios.append(q / p)
        quota_cores = round(min(ratios), 3) if ratios else None
        cpu_stat = _parse_kv_int(_read_text(cg["v1_cpu_ancestors"][0] / "cpu.stat"))

    return {
        "architecture": platform.machine(),
        "model_name": model_name,
        "logical_cpus": os.cpu_count(),
        "affinity_cpus": affinity,
        "affinity_count": len(affinity) if affinity is not None else None,
        "cpu_mhz_sample": round(mhz_values[0], 1) if mhz_values else None,
        "cgroup_cpu_quota_cores": quota_cores,
        "cgroup_cpu_quota_raw": cpu_quota_raw,
        "cgroup_cpu_stat": cpu_stat,
    }


def _read_proc_stat_cpu(root: Path) -> tuple[int, int] | None:
    raw = _read_text(root / "proc/stat")
    if not raw:
        return None
    for line in raw.splitlines():
        if line.startswith("cpu "):
            vals = []
            for tok in line.split()[1:]:
                v = _parse_int(tok)
                if v is not None:
                    vals.append(v)
            if len(vals) >= 4:
                idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
                total = sum(vals)
                return idle, total
    return None


def cpu_busy_percent_linux(seconds: float, root: Path = Path("/")) -> float | None:
    s0 = _read_proc_stat_cpu(root)
    if s0 is None:
        return None
    time.sleep(seconds)
    s1 = _read_proc_stat_cpu(root)
    if s1 is None:
        return None
    total = s1[1] - s0[1]
    idle = s1[0] - s0[0]
    return round(100.0 * (1.0 - idle / total), 1) if total > 0 else 0.0


# ------------------------------------------------------------------------------------------------- storage

def _mount_for_path(target: Path, root: Path = Path("/")) -> dict[str, str | None]:
    raw = _read_text(root / "proc/mounts")
    if not raw:
        return {"mountpoint": None, "fstype": None}
    best_mp = ""
    best_fs = None
    target_str = target.as_posix()
    for line in raw.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        mp, fs = parts[1], parts[2]
        if target_str == mp or target_str.startswith(mp.rstrip("/") + "/") or mp == "/":
            if len(mp) > len(best_mp):
                best_mp, best_fs = mp, fs
    return {"mountpoint": best_mp or None, "fstype": best_fs}


def storage_status_linux(workdir: Path, tmpdir: Path, required_bytes: int, root: Path = Path("/")) -> dict[str, Any]:
    """Check writable storage, mount/fstype, and note container backing-store caveats."""
    workdir.mkdir(parents=True, exist_ok=True)
    tmpdir.mkdir(parents=True, exist_ok=True)

    du = shutil.disk_usage(workdir)
    du_tmp = shutil.disk_usage(tmpdir)
    mount_work = _mount_for_path(workdir, root)
    mount_tmp = _mount_for_path(tmpdir, root)

    writable = False
    probe_error = None
    probe_file = workdir / f".rn30k_write_probe_{os.getpid()}"
    try:
        payload = b"reponeedle_storage_probe\n"
        with open(probe_file, "wb") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        if probe_file.read_bytes() == payload:
            writable = True
    except OSError as exc:
        probe_error = str(exc)
    finally:
        try:
            probe_file.unlink(missing_ok=True)
        except OSError:
            pass

    fstype = mount_work.get("fstype") or ""
    backing_caveat = fstype in ("overlay", "tmpfs") or fstype.startswith("fuse.")
    return {
        "workdir_free_bytes": du.free,
        "workdir_total_bytes": du.total,
        "free_gib": round(du.free / (2 ** 30), 1),
        "required_gib": round(required_bytes / (2 ** 30), 1),
        "tmpdir_free_bytes": du_tmp.free,
        "workdir_mount": mount_work,
        "tmpdir_mount": mount_tmp,
        "writable": writable,
        "probe_error": probe_error,
        "capacity_may_reflect_host_backing_store": backing_caveat,
        "ok": writable and du.free >= required_bytes,
    }


# ------------------------------------------------------------------------------------------------- container & power

def execution_environment_linux(root: Path = Path("/"), environ: dict[str, str] | None = None) -> dict[str, Any]:
    env = os.environ if environ is None else environ
    markers: list[str] = []
    if (root / ".dockerenv").exists():
        markers.append("dockerenv")
    if (root / "run/.containerenv").exists():
        markers.append("containerenv")

    pid1_cg = _read_text(root / "proc/1/cgroup") or ""
    if any(tok in pid1_cg.lower() for tok in ("docker", "kubepods", "containerd", "lxc", "podman")):
        markers.append("pid1_cgroup_container")

    kaggle_keys = sorted(k for k in env if k.startswith("KAGGLE_"))
    if kaggle_keys:
        markers.append("kaggle_env")

    dmi = {}
    for field in ("sys_vendor", "product_name", "bios_vendor"):
        val = _read_text(root / "sys/class/dmi/id" / field)
        if val:
            dmi[field] = val

    cg = discover_cgroups(root)
    if cg["v2_rel_path"] and cg["v2_rel_path"] != "/":
        markers.append("non_root_cgroup_v2")

    is_container = bool(markers)
    if "kaggle_env" in markers:
        classification = "cloud_container (Kaggle)"
    elif is_container:
        classification = "container_or_cloud"
    elif dmi:
        classification = "linux_host_or_vm"
    else:
        classification = "linux_unknown"

    os_release = {}
    raw_os = _read_text(root / "etc/os-release")
    if raw_os:
        for line in raw_os.splitlines():
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                os_release[k.strip()] = v.strip().strip('"')

    return {
        "classification": classification,
        "is_container": is_container,
        "container_markers": markers,
        "kaggle_env_keys_present": kaggle_keys,
        "dmi": dmi,
        "os_release": {k: os_release[k] for k in ("NAME", "VERSION", "PRETTY_NAME") if k in os_release},
        "glibc_version": platform.libc_ver(),
    }


def power_status_linux(policy: str = "strict", root: Path = Path("/"), environ: dict[str, str] | None = None) -> dict[str, Any]:
    """
    Auditable Linux power qualification.

    Policies:
      - ``strict``: requires hardware Mains online=1 (or refuses if no power_supply exists).
      - ``cloud``: accepts ``not_applicable_cloud_container`` when container/cloud indicators are
        present and no power_supply AC/battery interface exists; still refuses discharging battery
        or unclassified bare-metal hardware.
    """
    ps_dir = root / "sys/class/power_supply"
    supplies: list[dict[str, str | None]] = []
    if ps_dir.is_dir():
        for entry in sorted(ps_dir.iterdir()):
            if not entry.is_dir():
                continue
            supplies.append({
                "name": entry.name,
                "type": _read_text(entry / "type"),
                "online": _read_text(entry / "online"),
                "status": _read_text(entry / "status"),
            })

    discharging = any(s["type"] == "Battery" and s["status"] == "Discharging" for s in supplies)
    mains_online = any(s["type"] == "Mains" and s["online"] == "1" for s in supplies)
    exec_env = execution_environment_linux(root=root, environ=environ)

    if discharging:
        cls, ok = "battery", False
        reason = "Discharging battery reported in /sys/class/power_supply"
    elif mains_online:
        cls, ok = "mains", True
        reason = "Mains online=1 reported in /sys/class/power_supply"
    elif not supplies and policy == "cloud" and exec_env["is_container"]:
        cls, ok = "not_applicable_cloud_container", True
        reason = ("Cloud/container environment with no /sys/class/power_supply interface; "
                  "explicit --power-policy cloud accepted")
    else:
        cls, ok = "unknown_power_environment", False
        reason = ("No Mains AC sensor in /sys/class/power_supply"
                  + (" (pass --power-policy cloud only in verified cloud containers)" if policy != "cloud"
                     else " and no container/cloud markers detected"))

    return {
        "available": bool(supplies),
        "utc": _utc(),
        "policy": policy,
        "supplies": supplies,
        "container_detected": exec_env["is_container"],
        "container_markers": exec_env["container_markers"],
        "harness_ac_power_value": True if cls == "mains" else (False if cls == "battery" else None),
        "classification": cls,
        "reason": reason,
        "ok": ok,
    }


# ------------------------------------------------------------------------------------------------- background monitor

class LinuxResourceMonitor:
    """Polls container cgroup memory, OOM events, CPU throttling, and swap during benchmark execution."""

    def __init__(self, interval_s: float = 2.0, root: Path = Path("/")):
        self.interval_s = interval_s
        self.root = root
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._start_snap: dict[str, Any] | None = None
        self._end_snap: dict[str, Any] | None = None
        self._peak_cgroup_bytes: int = 0
        self._peak_swap_used_bytes: int = 0
        self._samples: int = 0
        self._started_utc: str | None = None
        self._errors: list[str] = []

    def _snapshot(self) -> dict[str, Any]:
        mem = memory_status_linux(self.root)
        cpu = cpu_info_linux(self.root)
        cg = discover_cgroups(self.root)
        ancestor_oom_events: dict[str, dict[str, int]] = {}
        for d in cg.get("v2_ancestors", [])[1:]:
            ev = _parse_kv_int(_read_text(d / "memory.events"))
            if ev:
                ancestor_oom_events[d.name or "/"] = {k: ev[k] for k in ("oom", "oom_kill", "oom_group_kill") if k in ev}
        return {
            "utc": _utc(),
            "cgroup_current_bytes": mem.get("cgroup_current_bytes"),
            "cgroup_peak_bytes": mem.get("cgroup_peak_bytes"),
            "cgroup_events": mem.get("cgroup_events", {}),
            "ancestor_oom_events": ancestor_oom_events,
            "swap_used_bytes": mem.get("swap_used_bytes", 0),
            "vmstat": mem.get("vmstat", {}),
            "memory_pressure_psi": mem.get("memory_pressure_psi", {}),
            "cgroup_cpu_stat": cpu.get("cgroup_cpu_stat", {}),
        }

    def _loop(self) -> None:
        try:
            while not self._stop.is_set():
                snap = self._snapshot()
                self._samples += 1
                cur = snap.get("cgroup_current_bytes") or 0
                if cur > self._peak_cgroup_bytes:
                    self._peak_cgroup_bytes = cur
                swp = snap.get("swap_used_bytes") or 0
                if swp > self._peak_swap_used_bytes:
                    self._peak_swap_used_bytes = swp
                self._end_snap = snap
                self._stop.wait(self.interval_s)
        except Exception as exc:
            self._errors.append(f"monitor_loop_error:{exc}")

    def start(self) -> None:
        self._started_utc = _utc()
        self._start_snap = self._snapshot()
        self._peak_cgroup_bytes = self._start_snap.get("cgroup_current_bytes") or 0
        self._peak_swap_used_bytes = self._start_snap.get("swap_used_bytes") or 0
        self._end_snap = self._start_snap
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self) -> dict[str, Any]:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            if self._thread.is_alive():
                self._errors.append("monitor_thread_did_not_terminate")
        end = self._snapshot()
        self._end_snap = end
        start = self._start_snap
        if start is None:
            self._errors.append("missing_start_snapshot")
            start = end

        counter_decreases: list[str] = []

        def delta(section: str, key: str) -> int | None:
            s_val = start.get(section, {}).get(key)
            e_val = end.get(section, {}).get(key)
            if not isinstance(s_val, int) or isinstance(s_val, bool) or not isinstance(e_val, int) or isinstance(e_val, bool):
                return None
            if e_val < s_val:
                counter_decreases.append(f"{section}.{key}:{s_val}->{e_val}")
                return None
            return e_val - s_val

        oom_delta = delta("cgroup_events", "oom")
        oom_kill_base = delta("cgroup_events", "oom_kill")
        oom_group_delta = delta("cgroup_events", "oom_group_kill")
        oom_kill_delta = (oom_kill_base + (oom_group_delta or 0)) if oom_kill_base is not None else None
        vm_oom_kill_delta = delta("vmstat", "oom_kill")
        nr_throttled_delta = delta("cgroup_cpu_stat", "nr_throttled")
        throttled_usec_delta = delta("cgroup_cpu_stat", "throttled_usec")
        pswpin_delta = delta("vmstat", "pswpin")
        pswpout_delta = delta("vmstat", "pswpout")
        pgmajfault_delta = delta("vmstat", "pgmajfault")

        ancestor_oom_detected = False
        for path_key, e_ev in end.get("ancestor_oom_events", {}).items():
            s_ev = start.get("ancestor_oom_events", {}).get(path_key, {})
            for k in ("oom", "oom_kill", "oom_group_kill"):
                if k in e_ev and k in s_ev and isinstance(e_ev[k], int) and isinstance(s_ev[k], int):
                    if e_ev[k] < s_ev[k]:
                        counter_decreases.append(f"ancestor_oom_events.{path_key}.{k}:{s_ev[k]}->{e_ev[k]}")
                    elif e_ev[k] > s_ev[k]:
                        ancestor_oom_detected = True

        oom_counters_present = (oom_delta is not None or oom_kill_base is not None or vm_oom_kill_delta is not None)
        oom_detected = bool(
            (oom_delta is not None and oom_delta > 0)
            or (oom_kill_delta is not None and oom_kill_delta > 0)
            or (vm_oom_kill_delta is not None and vm_oom_kill_delta > 0)
            or ancestor_oom_detected
        )

        return {
            "started_utc": self._started_utc,
            "ended_utc": end["utc"],
            "interval_s": self.interval_s,
            "samples": self._samples,
            "errors": list(self._errors),
            "oom_counters_present": oom_counters_present,
            "counter_decreases": counter_decreases,
            "peak_cgroup_current_bytes": self._peak_cgroup_bytes,
            "cgroup_reported_peak_bytes": end.get("cgroup_peak_bytes"),
            "peak_swap_used_bytes": self._peak_swap_used_bytes,
            "deltas": {
                "cgroup_oom": oom_delta,
                "cgroup_oom_kill": oom_kill_delta,
                "vmstat_oom_kill": vm_oom_kill_delta,
                "cpu_nr_throttled": nr_throttled_delta,
                "cpu_throttled_usec": throttled_usec_delta,
                "vmstat_pswpin": pswpin_delta,
                "vmstat_pswpout": pswpout_delta,
                "vmstat_pgmajfault": pgmajfault_delta,
            },
            "anomalies": {
                "oom_detected": oom_detected,
                "cpu_throttling_detected": bool(nr_throttled_delta is not None and nr_throttled_delta > 0),
                "swap_activity_detected": bool((pswpin_delta is not None and pswpin_delta > 0) or (pswpout_delta is not None and pswpout_delta > 0)),
            },
            "start_snapshot": start,
            "end_snapshot": end,
        }
