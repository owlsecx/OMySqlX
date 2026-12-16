from __future__ import annotations

from typing import Any, Dict, List, Tuple
import re

from .knowledge_base import _SHARED_DIR_RE
from .option_model import MyCnf, Opt, _ev, _loc, _norm_dir, is_replica, log_bin_state, secret_weakness, to_bool
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# CHECKS — LOGGING & FORENSICS + REPLICATION & GALERA
# ═══════════════════════════════════════════════════════════════


_LOG_PATH_OPTS = ("general_log_file", "slow_query_log_file", "log_error", "log_bin",
                  "server_audit_file_path", "audit_log_file", "relay_log")

def log_paths(conf: MyCnf) -> List[Tuple[str, str, Opt]]:
    out: List[Tuple[str, str, Opt]] = []
    datadir = _norm_dir(conf.sval("datadir", "/var/lib/mysql") or "/var/lib/mysql")
    for nm in _LOG_PATH_OPTS:
        o = conf.sv(nm)
        if o is None or not o.has_value or not o.value or to_bool(o.value) is not None and \
                o.value.strip().upper() in ("ON", "OFF", "0", "1"):
            continue
        v = o.value.strip()
        if not v.startswith("/") and not re.match(r"^[A-Za-z]:[\\/]", v):
            v = datadir + "/" + v
        out.append((nm, v, o))
    return out

def check_logging(conf: MyCnf) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if not conf.has_server():
        return ff
    lb = log_bin_state(conf)
    o = conf.sv("log_bin")
    if lb in ("off", "default-off"):
        ff.append(finding("MYX-080", evidence=(_ev(o) if o else "log_bin unset (" + conf.flavor +
                                               " default OFF)"),
                          severity="medium" if lb == "off" or conf.flavor == "mariadb" else "low",
                          **_loc(o, conf)))
    else:
        ff.append(finding("MYX-089", evidence=(_ev(o) if o else "log_bin default ON (MySQL 8)"),
                          **_loc(o, conf)))
        enc = conf.sv("binlog_encryption") or conf.sv("encrypt_binlog")
        if enc is None or to_bool(enc.value if enc.has_value else "ON") is False:
            ff.append(finding("MYX-086", evidence=_ev(enc) if enc else "binlog encryption unset",
                              **_loc(enc, conf)))
        sb = conf.sv("sync_binlog")
        if sb is not None and sb.value.strip() != "1":
            ff.append(finding("MYX-088", evidence=_ev(sb), **_loc(sb, conf)))
    g = conf.sv("general_log")
    if g is not None and to_bool(g.value if g.has_value else "ON") is not False:
        ff.append(finding("MYX-081", evidence=_ev(g), **_loc(g, conf)))
    lr = conf.sv("log_raw")
    if lr is not None and to_bool(lr.value if lr.has_value else "ON") is not False:
        ff.append(finding("MYX-082", evidence=_ev(lr), **_loc(lr, conf)))
    for nm, path, o in log_paths(conf):
        if _SHARED_DIR_RE.match(path):
            rid = "MYX-090" if nm == "slow_query_log_file" else "MYX-083"
            ff.append(finding(rid, evidence=_ev(o), file=o.file, line=o.line))
    if conf.sv("log_error") is None and not conf.sbool("syslog", False) and \
            conf.sv("log_syslog") is None:
        ff.append(finding("MYX-084", evidence="log_error unset", file=conf.display))
    lev = conf.sv("log_error_verbosity")
    if lev is not None and lev.value.strip() in ("0", "1"):
        ff.append(finding("MYX-085", evidence=_ev(lev), **_loc(lev, conf)))
    lw = conf.sv("log_warnings")
    if lw is not None and lw.value.strip() in ("0", "1"):
        ff.append(finding("MYX-085", evidence=_ev(lw), **_loc(lw, conf)))
    if conf.has_plugin("server_audit", "audit_log", "audit_log_filter", "libaudit_plugin",
                       "audit_plugin", "audit") is None and \
            not any(x.name.startswith("server_audit") or x.name.startswith("audit_log")
                    for x in conf.server_opts()):
        ff.append(finding("MYX-087", evidence="no audit plugin in plugin-load(-add)",
                          file=conf.display))
    return ff

# ═══════════════════════════════════════════════════════════════
# CHECKS — REPLICATION & GALERA
# ═══════════════════════════════════════════════════════════════

def check_replication(conf: MyCnf) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if not conf.has_server():
        return ff
    if is_replica(conf):
        ms = conf.sv("master_ssl")
        ssl_on = (ms is not None and to_bool(ms.value if ms.has_value else "ON") is True) or \
            conf.sv("master_ssl_ca") is not None or conf.sv("master_ssl_cert") is not None
        if not ssl_on:
            mh = conf.sv("master_host") or conf.sv("relay_log")
            ff.append(finding("MYX-100", evidence=(_ev(mh) if mh else "replica options present") +
                              "; no master-ssl / master-ssl-ca", **_loc(mh, conf)))
        ro = conf.sv("read_only")
        if ro is None or to_bool(ro.value if ro.has_value else "ON") is False:
            ff.append(finding("MYX-105", evidence=_ev(ro) if ro else "read_only unset", **_loc(ro, conf)))
    for o in conf.opts:
        if o.name == "master_password" and o.has_value and o.value:
            ff.append(finding("MYX-101", evidence=_ev(o), file=o.file, line=o.line))
    for nm in ("master_info_repository", "relay_log_info_repository"):
        o = conf.sv(nm)
        if o is not None and o.value.strip().upper() == "FILE":
            ff.append(finding("MYX-104", evidence=_ev(o), **_loc(o, conf)))
    bf = conf.sv("binlog_format")
    if bf is not None and bf.value.strip().upper() == "STATEMENT":
        ff.append(finding("MYX-106", evidence=_ev(bf), **_loc(bf, conf)))
    wsrep = conf.sbool("wsrep_on", False) or conf.sv("wsrep_provider") is not None and \
        (conf.sval("wsrep_provider") or "").lower() not in ("none", "")
    if wsrep:
        po = conf.sv("wsrep_provider_options")
        sm = conf.sv("wsrep_ssl_mode")
        has_ssl = (po is not None and "socket.ssl" in po.value.lower()) or \
            (sm is not None and sm.value.strip().upper() not in ("", "PROVIDER", "NONE"))
        if not has_ssl:
            ff.append(finding("MYX-102", evidence=(_ev(po) if po else "wsrep_provider_options lacks "
                                                   "socket.ssl_*"), **_loc(po, conf)))
        sa = conf.sv("wsrep_sst_auth")
        if sa is not None and ":" in sa.value and sa.value.split(":", 1)[1]:
            ff.append(finding("MYX-103", evidence=_ev(sa), **_loc(sa, conf)))
            why = secret_weakness(sa.value.split(":", 1)[1])
            if why:
                ff.append(finding("MYX-047", evidence=_ev(sa) + " — " + why, **_loc(sa, conf)))
        method = (conf.sval("wsrep_sst_method", "rsync") or "rsync").strip().lower()
        if method in ("rsync", "rsync_wan") and not has_ssl:
            o = conf.sv("wsrep_sst_method")
            ff.append(finding("MYX-107", evidence=_ev(o) if o else "wsrep_sst_method default rsync",
                              **_loc(o, conf)))
    return ff
