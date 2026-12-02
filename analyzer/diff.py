"""
Scan diff (#12): compare two ShieldScope JSON results and report what changed —
findings added / removed, score delta, protection-layer changes. Lets you gate CI
on *new* findings (regression) rather than the absolute count.
"""
_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}


def _key(f):
    """Stable identity for a finding across scans (id + where + a bit of evidence)."""
    return (f.get("id", ""), str(f.get("location", ""))[:80], str(f.get("evidence", ""))[:60])


def _fmap(result):
    out = {}
    for f in (result.get("extra") or []):
        out.setdefault(_key(f), f)
    return out


def _by_sev(findings):
    c = {}
    for f in findings:
        s = f.get("severity", "info")
        c[s] = c.get(s, 0) + 1
    return c


def _mech_names(result, bucket):
    return {m.get("name", m.get("id", "?"))
            for m in (result.get(bucket, {}) or {}).get("mechanisms", [])}


def diff(old, new):
    o, n = _fmap(old), _fmap(new)
    added = [n[k] for k in n if k not in o]
    removed = [o[k] for k in o if k not in n]
    added.sort(key=lambda f: _RANK.get(f.get("severity"), 9))
    removed.sort(key=lambda f: _RANK.get(f.get("severity"), 9))

    changes = {}
    for bucket in ("root", "ssl"):
        on, nn = _mech_names(old, bucket), _mech_names(new, bucket)
        changes[bucket] = {"added": sorted(nn - on), "removed": sorted(on - nn)}

    return {
        "file_old": (old.get("file") or {}).get("name"),
        "file_new": (new.get("file") or {}).get("name"),
        "score_old": old.get("score"), "score_new": new.get("score"),
        "score_delta": (new.get("score") or 0) - (old.get("score") or 0),
        "added": added, "removed": removed,
        "added_count": len(added), "removed_count": len(removed),
        "added_by_severity": _by_sev(added), "removed_by_severity": _by_sev(removed),
        "mechanisms": changes,
    }


def max_new_severity(d):
    """Most severe severity among ADDED findings, or None."""
    best = None
    for f in d.get("added", []):
        s = f.get("severity")
        if s in _RANK and (best is None or _RANK[s] < _RANK[best]):
            best = s
    return best


def exceeds(d, level):
    """True if any ADDED finding is at or above `level` (for a CI new-regression gate)."""
    thr = _RANK.get(level)
    if thr is None:
        return False
    return any(_RANK.get(f.get("severity"), 9) <= thr for f in d.get("added", []))
