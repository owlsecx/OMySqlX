from __future__ import annotations

from typing import Any, Dict, List, Optional, Set

from .colour_design_system import C, color
from .exports import _refs
from .finding_model import CATEGORIES, SEVERITIES, _SEV_COLOR, _SEV_RANK, sev_label
from .scoring import grade_color
from .ui_primitives import ok, print_header, section, table

# ═══════════════════════════════════════════════════════════════
# RENDERING
# ═══════════════════════════════════════════════════════════════


# ═══════════════════════════════════════════════════════════════

def score_bar(score: int, width: int = 24) -> str:
    filled = int(width * max(0, min(100, score)) / 100)
    clr = C.GREEN if score >= 75 else (C.YELLOW if score >= 45 else C.RED)
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)


def render_summary(rep: Dict[str, Any]) -> None:
    s = rep.get("summary") or {}
    if not s:
        return
    section("Effective server configuration")
    rows = [
        ["Flavour", str(s.get("flavor"))],
        ["Files", ", ".join(s.get("files", []))[:90]],
        ["Server groups", ", ".join(s.get("server_groups", [])) or "-"],
        ["bind-address", str(s.get("bind_address")) +
         ("  (skip-networking)" if s.get("skip_networking") else "")],
        ["port", str(s.get("port"))],
        ["TLS", str(s.get("tls"))],
        ["Auth plugin", str(s.get("auth_plugin"))],
        ["local_infile", str(s.get("local_infile"))],
        ["secure_file_priv", str(s.get("secure_file_priv"))],
        ["log_bin / general", str(s.get("log_bin")) + " / " + ("ON" if s.get("general_log") else "off")],
        ["datadir", str(s.get("datadir"))],
        ["Replica / Galera", ("yes" if s.get("replica") else "no") + " / " +
         ("yes" if s.get("galera") else "no")],
    ]
    for k, v in rows:
        print("  │ " + color(k.ljust(18), C.DIM) + color(v, C.WHITE))

def render_report(rep: Dict[str, Any], verbose: bool = True) -> None:
    print_header("OMySqlX — " + rep["target"])
    render_summary(rep)
    render_findings(rep, verbose=verbose)
    render_score(rep["score"])

def render_findings(rep: Dict[str, Any], verbose: bool = True,
                    categories: Optional[List[str]] = None) -> None:
    ff = [f for f in rep["findings"] if not categories or f["category"] in categories]
    if not ff:
        ok("No findings in scope.")
        return
    cur = None
    for f in sorted(ff, key=lambda x: (list(CATEGORIES).index(x["category"])
                                       if x["category"] in CATEGORIES else 99,
                                       -_SEV_RANK.get(x["severity"], 0))):
        if f["category"] != cur:
            cur = f["category"]
            section(CATEGORIES.get(cur, cur))
        loc = f["file"] + (":" + str(f["line"]) if f["line"] else "")
        print("  │ " + sev_label(f["severity"]) + " " + color(f["rule"], C.DIM) + "  " +
              color(f["title"], C.WHITE + C.BOLD))
        if f["evidence"]:
            print("  │      " + color("evidence: ", C.DIM) + color(f["evidence"], C.CYAN))
        if loc:
            print("  │      " + color("location: ", C.DIM) + color(loc, C.DIM))
        if verbose and f["severity"] not in ("info", "pass"):
            refs = _refs(f)
            if refs:
                print("  │      " + color("refs:     ", C.DIM) + color(refs, C.MAGENTA))
            if f["fix"] and f["fix"] != "—":
                print("  │      " + color("fix:      ", C.DIM) + color(f["fix"], C.GREEN))

def render_score(sc: Dict[str, Any], label: str = "Score") -> None:
    g = sc["grade"]
    print()
    print("  " + color(label.ljust(10), C.BOLD) + score_bar(sc["score"]) + "  " +
          color(str(sc["score"]).rjust(3) + "/100", C.WHITE) + "   grade " +
          color(g, grade_color(g) + C.BOLD))
    cnt = sc["counts"]
    parts = []
    for s in SEVERITIES[:5]:
        if cnt.get(s):
            parts.append(color(str(cnt[s]) + " " + s, _SEV_COLOR[s]))
    print("  " + " " * 10 + (" · ".join(parts) if parts else color("no issues", C.GREEN)))


def render_result(result: Dict[str, Any], verbose: bool = True) -> None:
    for r in result["reports"]:
        render_report(r, verbose)
    if len(result["reports"]) > 1:
        print_header("Overall")
        rows = []
        for r in result["reports"]:
            sc = r["score"]
            rows.append([r["target"], color(sc["grade"], grade_color(sc["grade"])),
                         str(sc["score"]), str(sc["counts"]["critical"]),
                         str(sc["counts"]["high"]), str(sc["counts"]["medium"])])
        table(["Target", "Grade", "Score", "Crit", "High", "Med"], rows, max_col=56)
        render_score(result["overall"], "Overall")
    print()

def top_actions(result: Dict[str, Any], n: int = 5) -> List[Dict[str, Any]]:
    seen: Set[str] = set()
    out = []
    for r in result["reports"]:
        for f in r["findings"]:
            if f["severity"] in ("info", "pass") or f["rule"] in seen:
                continue
            seen.add(f["rule"])
            out.append(f)
    return sorted(out, key=lambda f: -_SEV_RANK.get(f["severity"], 0))[:n]
