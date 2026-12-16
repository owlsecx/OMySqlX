from __future__ import annotations

from pathlib import Path
from typing import List, Optional
import argparse
import csv
import io
import json
import sys

from .identity_constants import __version__, __website__
from .colour_design_system import no_color, set_no_color
from .config import CONFIG
from .demo_selftest import run_demo
from .discovery import discover, drop_fragments
from .exports import EXPORTERS, _md_esc
from .finding_model import SEVERITIES, sev_at_least
from .interactive_modules import HARDENED_TEMPLATE
from .option_model import MyCnf
from .path_helpers import Ctx
from .rendering import render_result
from .rule_catalogue import RULES
from .scoring import audit_targets, filter_min, worst_severity

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════


# ═══════════════════════════════════════════════════════════════

_EPILOG = """examples:
  OMySqlX --conf /etc/mysql/my.cnf               audit one file (+ !include / !includedir)
  OMySqlX --conf my.cnf --conf ~/.my.cnf         audit several files
  OMySqlX --root /mnt/image                      discover & audit an offline tree
  OMySqlX --scan                                 discover option files on this host
  OMySqlX --root /mnt/img --format sarif -o omysqlx.sarif
  OMySqlX --conf my.cnf --min-severity medium --fail-on high
  OMySqlX --list-rules --format md
  OMySqlX --demo                                 self-test (exit 3 if a detection is missed)

exit codes: 0 ok · 1 error · 2 --fail-on threshold reached · 3 demo self-test failed
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _list_rules_text(fmt: str) -> str:
    if fmt == "json":
        return json.dumps(list(RULES.values()), indent=2)
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "severity", "category", "title", "cis", "cwe", "mitre", "remediation"])
        for r in RULES.values():
            w.writerow([r["id"], r["severity"], r["category"], r["title"], r["cis"], r["cwe"],
                        r["mitre"], r["remediation"]])
        return buf.getvalue()
    if fmt == "md":
        L = ["| ID | Severity | Category | Title | CIS | CWE | ATT&CK |", "|---|---|---|---|---|---|---|"]
        for r in RULES.values():
            L.append("| " + " | ".join([r["id"], r["severity"], r["category"], _md_esc(r["title"]),
                                        _md_esc(r["cis"]), r["cwe"], r["mitre"]]) + " |")
        return "\n".join(L)
    L = []
    for r in RULES.values():
        L.append(r["id"].ljust(9) + r["severity"].upper().ljust(10) + r["category"].ljust(12) +
                 r["title"] + ("  [" + " ".join(x for x in (r["cwe"], r["mitre"]) if x) + "]"
                               if r["cwe"] or r["mitre"] else ""))
    return "\n".join(L)


def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OMySqlX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OMySqlX — offline MySQL / MariaDB configuration auditor")
    parser.add_argument("-c", "--conf", metavar="FILE", action="append",
                        help="option file to audit (repeatable)")
    parser.add_argument("-r", "--root", metavar="DIR",
                        help="offline filesystem root; discover option files & resolve paths inside it")
    parser.add_argument("--scan", action="store_true",
                        help="discover option files on this host (or under --root)")
    parser.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this level")
    parser.add_argument("--fail-on", choices=["none"] + SEVERITIES[:5],
                        help="exit 2 if any finding is at/above this severity")
    parser.add_argument("-f", "--format", choices=list(EXPORTERS), help="report format")
    parser.add_argument("--txt", action="store_true", help="shortcut for --format txt")
    parser.add_argument("--md", action="store_true", help="shortcut for --format md")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("--csv", action="store_true", help="shortcut for --format csv")
    parser.add_argument("--sarif", action="store_true", help="shortcut for --format sarif")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--flavor", choices=["auto", "mysql", "mariadb"],
                        help="force flavour-specific defaults")
    parser.add_argument("--no-includes", action="store_true", help="do not follow !include / !includedir")
    parser.add_argument("--no-perms", action="store_true", help="skip file-permission checks")
    parser.add_argument("--no-home", action="store_true", help="skip ~/.my.cnf / history checks")
    parser.add_argument("--show-secrets", action="store_true", help="do not mask passwords in output")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--template", action="store_true", help="print a hardened option file template")
    parser.add_argument("--demo", action="store_true", help="run the built-in self-test")
    parser.add_argument("-q", "--quiet", action="store_true", help="compact output (no refs / fixes)")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version",
                        version=f"OMySqlX {__version__} — Professional Edition ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    if args.no_includes:
        CONFIG["follow_includes"] = False
    if args.no_perms:
        CONFIG["check_perms"] = False
    if args.no_home:
        CONFIG["check_home_cnf"] = False
    if args.show_secrets:
        CONFIG["show_pass"] = True
    if args.flavor:
        CONFIG["assume_flavor"] = args.flavor
    fmt = args.format or "txt"
    for k in ("txt", "md", "json", "csv", "sarif"):
        if getattr(args, k):
            fmt = k

    if args.list_rules:
        return _emit(_list_rules_text(fmt), args.output)
    if args.template:
        return _emit(HARDENED_TEMPLATE, args.output)
    if args.demo:
        return run_demo(verbose=not args.quiet)

    if args.root and not Path(args.root).expanduser().is_dir():
        print(f"[ERROR] --root is not a directory: {args.root}", file=sys.stderr)
        return 1
    ctx = Ctx(args.root)
    paths: List[Path] = []
    for c in args.conf or []:
        p = ctx.real(c) if (ctx.root and c.startswith("/") and
                            not Path(c).expanduser().exists()) else Path(c).expanduser()
        if not p.is_file():
            print(f"[ERROR] option file not found: {c}", file=sys.stderr)
            return 1
        paths.append(p)
    with_users = False
    if args.root or args.scan:
        base = ctx.root if ctx.root else Path("/")
        found = discover(base)
        confs = drop_fragments([MyCnf(f, ctx).load() for f in found])
        known = {str(p.resolve()) for p in paths}
        for c in confs:
            if str(c.path.resolve()) not in known:
                paths.append(c.path)
        with_users = True
        if not found:
            print(f"[!] no MySQL / MariaDB option files discovered under {base}", file=sys.stderr)
    if not paths and not with_users:
        parser.print_help()
        return 0

    result = audit_targets(paths, ctx, with_users=with_users)
    if not result["reports"]:
        return 0
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    shown = filter_min(result, min_sev)

    rc = 0
    if fmt != "txt" or args.output:
        rc = _emit(EXPORTERS[fmt][0](shown), args.output)
    else:
        render_result(shown, verbose=not args.quiet)
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if fail_on and fail_on != "none":
        ws = worst_severity(result)
        if sev_at_least(ws, fail_on) and ws != "pass":
            print(f"[FAIL] worst severity '{ws}' ≥ --fail-on '{fail_on}'", file=sys.stderr)
            return 2
    return rc
