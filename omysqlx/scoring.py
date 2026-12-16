from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Set, Tuple
import time

from .identity_constants import __version__
from .checks_auth import check_auth
from .checks_dangerous import check_features
from .checks_logging_repl import check_logging, check_replication
from .checks_network_tls import check_network, check_tls
from .checks_perms_hardening import check_hardening, check_hygiene, check_perms
from .colour_design_system import C
from .config import CONFIG
from .finding_model import SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .host_level_checks import check_user_files
from .option_model import MyCnf
from .path_helpers import Ctx
from .rule_catalogue import finding
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# SCORING & AUDIT DRIVER
# ═══════════════════════════════════════════════════════════════


def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        # diminishing returns for repeats of the same rule
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        pen += int(p / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    return {"score": score, "grade": g, "counts": counts}

def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out = []
    for f in findings:
        k = (f["rule"], f["evidence"], f["file"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out

def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"],
                                           f["file"], f["line"]))


def audit_conf(path: Path, ctx: Ctx) -> Dict[str, Any]:
    t0 = time.time()
    conf = MyCnf(path, ctx).load()
    ff: List[Dict[str, Any]] = []
    for fn in (check_network, check_tls, check_auth, check_features, check_logging,
               check_replication, check_perms, check_hardening, check_hygiene):
        try:
            ff.extend(fn(conf))
        except Exception as e:  # never let one check kill the audit
            ff.append(finding("MYX-166", title="Internal check error (" + fn.__name__ + ")",
                              evidence=type(e).__name__ + ": " + str(e), file=conf.display,
                              severity="info"))
    ff.append(finding("MYX-165", file=conf.display,
                      evidence=conf.flavor + " (" + conf.flavor_why + "), " + str(len(conf.opts)) +
                      " options in " + str(len(conf.files)) + " file(s), server groups: " +
                      (", ".join(conf.server_groups()) or "none")))
    ff = sort_findings(dedupe(ff))
    return {
        "target": conf.display, "path": str(path), "flavor": conf.flavor,
        "summary": conf.summary(),
        "options": [o.to_dict() for o in conf.effective().values()],
        "findings": ff, "score": compute_score(ff),
        "elapsed": round(time.time() - t0, 3), "timestamp": stamp(utc=True) + "Z",
    }

def audit_targets(paths: List[Path], ctx: Ctx, with_users: bool = False) -> Dict[str, Any]:
    reports = []
    for p in paths:
        reports.append(audit_conf(p, ctx))
    extra: List[Dict[str, Any]] = []
    if with_users and CONFIG.get("check_home_cnf", True):
        try:
            extra.extend(check_user_files(ctx))
        except Exception as e:
            extra.append(finding("MYX-166", evidence=type(e).__name__ + ": " + str(e)))
    if extra:
        extra = sort_findings(dedupe(extra))
        reports.append({"target": "(host — user option files)", "path": "", "flavor": "-",
                        "summary": {}, "options": [], "findings": extra,
                        "score": compute_score(extra), "elapsed": 0.0,
                        "timestamp": stamp(utc=True) + "Z"})
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OMySqlX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root) if ctx.root else None, "reports": reports,
            "overall": compute_score(allf)}

def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out

def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
