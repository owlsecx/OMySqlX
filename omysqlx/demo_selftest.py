from __future__ import annotations

from pathlib import Path
from typing import List, Tuple
import json
import os
import shutil
import tempfile

from .identity_constants import __version__
from .exports import EXPORTERS
from .host_level_checks import check_user_files
from .path_helpers import Ctx
from .rendering import render_report
from .scoring import audit_conf, compute_score, dedupe, sort_findings
from .ui_primitives import err, info, ok, print_header, stamp, warn

# ═══════════════════════════════════════════════════════════════
# DEMO / SELF-TEST
# ═══════════════════════════════════════════════════════════════


# ═══════════════════════════════════════════════════════════════

_DEMO_VULN = """# OMySqlX demo — deliberately insecure my.cnf
[client]
user          = root
password      = root123
local-infile  = 1

[mysqld]
user                          = root
bind-address                  = 0.0.0.0
port                          = 3306
datadir                       = /var/lib/mysql
skip-ssl
local_infile                  = ON
symbolic-links                = 1
default_authentication_plugin = mysql_native_password
secure_file_priv              = ""
general_log                   = 1
general_log_file              = /tmp/mysql-general.log
skip-log-bin
master-host                   = 10.0.0.9
master-user                   = repl
master-password               = repl
relay-log                     = relay-bin
master_info_repository        = FILE

!include /etc/mysql/extra.cnf
!includedir /etc/mysql/missing.d
"""

_DEMO_VULN_INC = """# included fragment
[mysqld]
allow-suspicious-udfs
log-raw          = ON
bind_adress      = 0.0.0.0
plugin-load-add  = lib_mysqludf_sys.so
"""

_DEMO_VULN_HOME = """[client]
user     = alice
password = Sup3rSecretButReadable!
"""

_DEMO_HARD = """# OMySqlX demo — hardened MySQL 8.4 my.cnf
[mysqld]
user                         = mysql
bind-address                 = 127.0.0.1
mysqlx                       = OFF
skip-name-resolve
datadir                      = /var/lib/mysql
socket                       = /run/mysqld/mysqld.sock
ssl_ca                       = /etc/mysql/tls/ca.pem
ssl_cert                     = /etc/mysql/tls/server-cert.pem
ssl_key                      = /etc/mysql/tls/server-key.pem
require_secure_transport     = ON
tls_version                  = TLSv1.2,TLSv1.3
authentication_policy        = caching_sha2_password
early-plugin-load            = keyring_file.so
keyring_file_data            = /var/lib/mysql-keyring/keyring
plugin-load-add              = validate_password.so;connection_control.so;audit_log.so
validate_password.policy     = STRONG
validate_password.length     = 16
default_password_lifetime    = 180
local_infile                 = 0
skip-symbolic-links
secure_file_priv             = /var/lib/mysql-files
sql_mode                     = STRICT_ALL_TABLES,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION
log_bin                      = /var/log/mysql/mysql-bin
server_id                    = 1
binlog_format                = ROW
binlog_encryption            = ON
sync_binlog                  = 1
log_error                    = /var/log/mysql/error.log
log_error_verbosity          = 3
general_log                  = 0
log-raw                      = OFF
default_table_encryption     = ON
max_user_connections         = 50

[client]
ssl-mode = VERIFY_IDENTITY
"""

_DEMO_EXPECT_VULN: List[Tuple[str, str]] = [
    ("MYX-001", "bind-address = 0.0.0.0"),
    ("MYX-002", "public bind with no TLS at all"),
    ("MYX-022", "skip-ssl disables TLS"),
    ("MYX-060", "local_infile = ON"),
    ("MYX-061", "symbolic-links = 1"),
    ("MYX-040", "mysql_native_password default auth"),
    ("MYX-043", "no password-strength plugin"),
    ("MYX-062", "secure_file_priv empty"),
    ("MYX-065", "allow-suspicious-udfs (via !include)"),
    ("MYX-080", "skip-log-bin"),
    ("MYX-081", "general_log = 1"),
    ("MYX-082", "log-raw = ON"),
    ("MYX-083", "general log under /tmp"),
    ("MYX-046", "plaintext client password"),
    ("MYX-047", "weak password root123"),
    ("MYX-070", "client local-infile"),
    ("MYX-100", "replication without SSL"),
    ("MYX-101", "master-password in config"),
    ("MYX-104", "master_info_repository = FILE"),
    ("MYX-121", "password file world-readable"),
    ("MYX-122", "datadir mode 0755"),
    ("MYX-140", "user = root"),
    ("MYX-144", "lib_mysqludf_sys plugin"),
    ("MYX-160", "typo bind_adress"),
    ("MYX-162", "missing !includedir"),
]

def _mk(p: Path, text: str, mode: int) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p

def _build_demo_trees(tmp: Path) -> Tuple[Path, Path]:
    vr = tmp / "vuln-root"
    _mk(vr / "etc/mysql/extra.cnf", _DEMO_VULN_INC, 0o644)
    _mk(vr / "etc/mysql/my.cnf", _DEMO_VULN, 0o644)
    (vr / "var/lib/mysql").mkdir(parents=True)
    os.chmod(vr / "var/lib/mysql", 0o755)
    _mk(vr / "home/alice/.my.cnf", _DEMO_VULN_HOME, 0o644)
    hr = tmp / "hard-root"
    _mk(hr / "etc/mysql/my.cnf", _DEMO_HARD, 0o644)
    for n in ("ca.pem", "server-cert.pem"):
        _mk(hr / "etc/mysql/tls" / n, "-----BEGIN CERTIFICATE-----\nDEMO\n-----END CERTIFICATE-----\n",
            0o644)
    _mk(hr / "etc/mysql/tls/server-key.pem",
        "-----BEGIN PRIVATE KEY\x2d----\nDEMO\n-----END PRIVATE KEY\x2d----\n", 0o600)
    for d, m in (("var/lib/mysql", 0o750), ("var/lib/mysql-files", 0o750),
                 ("var/lib/mysql-keyring", 0o750), ("var/log/mysql", 0o750)):
        (hr / d).mkdir(parents=True, exist_ok=True)
        os.chmod(hr / d, m)
    _mk(hr / "var/log/mysql/error.log", "", 0o640)
    return vr, hr

def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="omysqlx-demo-"))
    rc = 0
    try:
        os.chmod(tmp, 0o700)
        vr, hr = _build_demo_trees(tmp)
        vctx, hctx = Ctx(str(vr)), Ctx(str(hr))
        rv = audit_conf(vr / "etc/mysql/my.cnf", vctx)
        uf = check_user_files(vctx)
        rv["findings"] = sort_findings(dedupe(rv["findings"] + uf))
        rv["score"] = compute_score(rv["findings"])
        rh = audit_conf(hr / "etc/mysql/my.cnf", hctx)
        if verbose:
            render_report(rv, verbose=False)
            render_report(rh, verbose=False)
        print_header("Self-test verdict")
        got = {f["rule"] for f in rv["findings"]}
        missed = []
        for rid, why in _DEMO_EXPECT_VULN + [("MYX-123", "~alice/.my.cnf 0644 with password")]:
            if rid in got:
                ok(rid + "  detected — " + why)
            else:
                err(rid + "  MISSED   — " + why)
                missed.append(rid)
        if rv["flavor"] != "mysql":
            warn("vulnerable flavour detected as " + rv["flavor"])
        bad = [f for f in rh["findings"] if f["severity"] in ("critical", "high")]
        if bad:
            for f in bad:
                err("hardened config false positive: " + f["rule"] + " " + f["title"] +
                    " — " + f["evidence"])
            missed.append("hardened-fp")
        else:
            ok("hardened my.cnf: no high/critical findings (grade " + rh["score"]["grade"] +
               ", flavour " + rh["flavor"] + ")")
        hard_got = {f["rule"] for f in rh["findings"]}
        for rid in ("MYX-001", "MYX-002", "MYX-020", "MYX-022", "MYX-060", "MYX-062"):
            if rid in hard_got:
                err(rid + " wrongly raised on hardened config")
                missed.append(rid + "-fp")
        if rv["score"]["grade"] not in ("E", "F"):
            err("vulnerable config graded " + rv["score"]["grade"] + " (expected E/F)")
            missed.append("grade")
        for fmt, (fn, _ext) in EXPORTERS.items():
            try:
                txt = fn({"tool": "OMySqlX", "version": __version__, "generated": stamp(True),
                          "root": None, "reports": [rv, rh],
                          "overall": compute_score(rv["findings"] + rh["findings"])})
                if fmt in ("json", "sarif"):
                    json.loads(txt)
                ok("export " + fmt.upper() + " ok (" + str(len(txt)) + " bytes)")
            except Exception as e:
                err("export " + fmt + " failed: " + str(e))
                missed.append("export-" + fmt)
        print()
        if missed:
            err("Self-test FAILED: " + ", ".join(missed))
            rc = 3
        else:
            ok("Self-test passed — all expected detections present.")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        info("Temporary demo files removed: " + str(tmp))
    return rc
