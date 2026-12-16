from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional
import getpass

from .identity_constants import __author__, __version__, __website__
from .colour_design_system import C, color
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .demo_selftest import run_demo
from .discovery import discover, drop_fragments
from .finding_model import CATEGORIES, SEVERITIES, _SEV_PENALTY, sev_label
from .option_model import MyCnf, charset_bits, mask_if_secret, secret_weakness, shannon_bits
from .path_helpers import Ctx
from .rendering import render_findings, render_result, top_actions
from .rule_catalogue import RULES
from .save_clipboard import _safe_name, offer_clipboard, offer_export, offer_save
from .scoring import audit_targets, filter_min
from .ui_primitives import ask, confirm, err, hint, info, menu_choice, ok, print_header, progress_bar, section, table, warn

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════


# ═══════════════════════════════════════════════════════════════

_LAST: Dict[str, Any] = {}

def _ask_path(prompt: str, must_dir: bool = False) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if must_dir and not p.is_dir():
        err("Not a directory: " + str(p))
        return None
    if not must_dir and not p.is_file():
        err("Not a file: " + str(p))
        return None
    return p

def _run_and_show(paths: List[Path], ctx: Ctx, users: bool = False, label: str = "") -> None:
    if not paths and not users:
        warn("Nothing to audit.")
        return
    for i, p in enumerate(paths, 1):
        print(progress_bar(i, len(paths), label=ctx.display(p)), end="\r")
    if paths:
        print()
    res = audit_targets(paths, ctx, with_users=users)
    res = filter_min(res, CONFIG.get("min_severity", "info"))
    _LAST["result"] = res
    render_result(res, verbose=True)
    acts = top_actions(res)
    if acts:
        section("Top priority fixes")
        for i, f in enumerate(acts, 1):
            print("  │ " + str(i) + ". " + sev_label(f["severity"]) + " " + f["title"])
    offer_export(res, label)

def module_audit_file() -> None:
    print_header("Audit an option file")
    hint("my.cnf, my.ini, mariadb.cnf or a conf.d fragment — !include / !includedir are followed.")
    p = _ask_path("Path to option file")
    if p:
        _run_and_show([p], Ctx(None), label=_safe_name(str(p)))

def _discover_and_run(base: Path, ctx: Ctx, label: str) -> None:
    info("Discovering MySQL / MariaDB option files ...")
    found = discover(base)
    if not found:
        warn("No MySQL / MariaDB option files found under " + str(base))
    else:
        for f in found:
            ok(ctx.display(f))
    confs = drop_fragments([MyCnf(f, ctx).load() for f in found])
    _run_and_show([c.path for c in confs], ctx, users=True, label=label)

def module_audit_root() -> None:
    print_header("Audit an offline filesystem tree (--root)")
    hint("e.g. a mounted image, container export or backup — paths resolve inside the root.")
    p = _ask_path("Root directory", must_dir=True)
    if not p:
        return
    ctx = Ctx(str(p))
    _discover_and_run(ctx.root or p, ctx, _safe_name(str(p)))

def module_scan_local() -> None:
    print_header("Scan this host")
    hint("Searches /etc/mysql, /etc/my.cnf.d, /usr/local/etc, /opt ... and ~/.my.cnf. Read-only.")
    _discover_and_run(Path("/"), Ctx(None), "localhost")

def module_category_view() -> None:
    res = _LAST.get("result")
    if not res:
        warn("Run an audit first.")
        return
    print_header("Findings by category")
    keys = list(CATEGORIES)
    opts = {str(i): CATEGORIES[k] for i, k in enumerate(keys, 1)}
    ch = menu_choice(opts, "Category")
    if not ch:
        return
    cat = keys[int(ch) - 1]
    for r in res["reports"]:
        print_header(r["target"])
        render_findings(r, verbose=True, categories=[cat])

def module_effective_options() -> None:
    print_header("Effective server options (last value wins)")
    p = _ask_path("Path to option file")
    if not p:
        return
    conf = MyCnf(p, Ctx(None)).load()
    info("Flavour: " + conf.flavor + " (" + conf.flavor_why + ")")
    info("Files  : " + ", ".join(d for _, d in conf.files))
    rows = []
    for o in sorted(conf.effective().values(), key=lambda x: x.name):
        rows.append([o.name, mask_if_secret(o.name, o.value) if o.has_value else color("(flag)", C.DIM),
                     "[" + o.group + "]", Path(o.file).name + ":" + str(o.line)])
    if rows:
        table(["Option", "Value", "Group", "Origin"], rows, max_col=50)
    else:
        warn("No server-group options found.")

def module_password_check() -> None:
    print_header("Password strength check (offline)")
    hint("Evaluates a candidate account / replication password locally. Nothing is sent.")
    try:
        import getpass
        s = getpass.getpass(color("  [»] Password (hidden): ", C.CYAN))
    except (EOFError, KeyboardInterrupt):
        return
    if not s:
        err("Empty password."); return
    why = secret_weakness(s)
    bits = int(min(shannon_bits(s), charset_bits(s)))
    info("Length " + str(len(s)) + ", estimated entropy ~" + str(bits) + " bits")
    if why:
        err("Weak: " + why)
    else:
        ok("Strong enough for a MySQL / MariaDB account.")
    hint("Prefer: CREATE USER 'app'@'10.0.0.%' IDENTIFIED WITH caching_sha2_password BY '…' "
         "REQUIRE SSL;")

def module_rules() -> None:
    print_header("Rule catalogue")
    rows = []
    for rid, r in RULES.items():
        rows.append([rid, sev_label(r["severity"]), CATEGORIES.get(r["category"], r["category"]),
                     r["title"], r["cwe"], r["mitre"]])
    table(["ID", "Severity", "Category", "Title", "CWE", "ATT&CK"], rows, max_col=52)
    print()
    info(str(len(RULES)) + " rules.")

def module_demo() -> None:
    print_header("Self-test demo")
    rc = run_demo(verbose=confirm("Show the full demo reports?", False))
    if rc == 0:
        ok("Demo exit code 0")
    else:
        err("Demo exit code " + str(rc))

def module_hardening_template() -> None:
    print_header("Hardened configuration template")
    print(color(HARDENED_TEMPLATE, C.GREEN))
    offer_save(HARDENED_TEMPLATE, "99-omysqlx-hardened.cnf")
    offer_clipboard(HARDENED_TEMPLATE)

HARDENED_TEMPLATE = """# ── OMySqlX hardened baseline (MySQL 8.0/8.4 · MariaDB 10.11/11.x) ──
# Install as /etc/mysql/conf.d/99-hardened.cnf  (root:root 0644, no secrets)
[mysqld]
user                       = mysql
bind-address               = 127.0.0.1          # or the single private interface
# skip-networking                               # socket-only deployments
skip-name-resolve
local_infile               = 0
skip-symbolic-links
secure_file_priv           = /var/lib/mysql-files
sql_mode                   = STRICT_ALL_TABLES,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION
# ── TLS ──
ssl_ca                     = /etc/mysql/tls/ca.pem
ssl_cert                   = /etc/mysql/tls/server-cert.pem
ssl_key                    = /etc/mysql/tls/server-key.pem   # 0400 mysql
require_secure_transport   = ON
tls_version                = TLSv1.2,TLSv1.3
# ── authentication ──
# MySQL : authentication_policy = caching_sha2_password
#         plugin-load-add = validate_password.so;connection_control.so
#         validate_password.policy = STRONG
#         validate_password.length = 14
# MariaDB: plugin_load_add = simple_password_check
#          simple_password_check_minimal_length = 14
#          max_password_errors = 10
default_password_lifetime  = 365
# ── logging & forensics ──
log_error                  = /var/log/mysql/error.log
log_error_verbosity        = 3                  # MariaDB: log_warnings = 2
log_bin                    = /var/log/mysql/mysql-bin
server_id                  = 1
binlog_format              = ROW
sync_binlog                = 1
binlog_expire_logs_seconds = 1209600
general_log                = 0
log-raw                    = OFF
# MySQL : binlog_encryption = ON  (needs keyring component)
# MariaDB: plugin_load_add = server_audit ; server_audit_logging = ON
#          plugin_load_add = file_key_management ; encrypt_binlog = ON
# ── replicas ──
# read_only = ON ; super_read_only = ON
# CHANGE REPLICATION SOURCE TO SOURCE_SSL=1, SOURCE_SSL_VERIFY_SERVER_CERT=1, ...
"""

def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<16} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "show_pass" and CONFIG[k]:
                warn("Passwords will be printed in clear text in reports.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    if not 1 <= nv <= 100000:
                        raise ValueError("value must be 1–100000")
                elif k == "min_severity":
                    if v not in SEVERITIES:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                    nv = v
                elif k == "fail_on":
                    if v not in SEVERITIES + ["none"]:
                        raise ValueError("one of none, " + ", ".join(SEVERITIES[:5]))
                    nv = v
                elif k == "assume_flavor":
                    if v not in ("auto", "mysql", "mariadb"):
                        raise ValueError("one of auto, mysql, mariadb")
                    nv = v
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OMySqlX")
    print()
    info(f"Version : {__version__} — Professional Edition")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Scoring model")
    for s in SEVERITIES[:4]:
        print(f"  │ {sev_label(s)} penalty {_SEV_PENALTY[s]}")
    print()
    hint("Offline by design: option files are only read, never modified. No server connection.")
    hint("Mapped to CIS Oracle MySQL / MariaDB Benchmarks, CWE and MITRE ATT&CK.")
    hint("Audit only systems you own or are authorised to assess.")
