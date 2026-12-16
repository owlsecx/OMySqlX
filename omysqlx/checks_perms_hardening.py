from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List
import difflib
import re
import stat

from .checks_logging_repl import log_paths
from .config import CONFIG
from .knowledge_base import KNOWN_OPTIONS, _DEPRECATED, _RISKY_PLUGINS, _SECURITY_TYPO_TARGETS, _SHARED_DIR_RE
from .option_model import MyCnf, Opt, _SECRET_NAMES, _ev, _loc, _norm_dir, is_exposed, is_secret_name, mask_if_secret, to_bool
from .path_helpers import file_mode, is_group_readable, is_group_writable, is_world_readable, is_world_writable, mode_str
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# CHECKS — FILE PERMISSIONS + HARDENING + HYGIENE
# ═══════════════════════════════════════════════════════════════


def file_has_secret(conf: MyCnf, disp: str) -> List[str]:
    return [o.raw for o in conf.opts if o.file == disp and is_secret_name(o.name) and
            o.has_value and o.value]

def check_perms(conf: MyCnf) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if not CONFIG.get("check_perms", True):
        return ff
    for real, disp in conf.files:
        if is_world_writable(real):
            ff.append(finding("MYX-120", evidence=disp + " mode " + mode_str(real), file=disp))
        elif is_group_writable(real):
            ff.append(finding("MYX-126", evidence=disp + " mode " + mode_str(real), file=disp))
        sec = file_has_secret(conf, disp)
        if sec and is_world_readable(real):
            ff.append(finding("MYX-121", evidence=disp + " mode " + mode_str(real) + " holds " +
                              ", ".join(sorted(set(sec))), file=disp))
        elif sec and is_group_readable(real) and Path(disp).name == ".my.cnf":
            ff.append(finding("MYX-123", evidence=disp + " mode " + mode_str(real), file=disp))
    if conf.has_server():
        dd = _norm_dir(conf.sval("datadir", "") or "")
        if dd:
            rp = conf.ctx.real(dd)
            if rp.is_dir():
                m = file_mode(rp) or 0
                if m & (stat.S_IROTH | stat.S_IWOTH | stat.S_IXOTH):
                    o = conf.sv("datadir")
                    ff.append(finding("MYX-122", evidence="datadir " + dd + " mode " + mode_str(rp),
                                      severity="critical" if m & stat.S_IWOTH else "high",
                                      **_loc(o, conf)))
            else:
                ff.append(finding("MYX-128", evidence="datadir " + dd, file=conf.display))
        ko = conf.sv("ssl_key")
        if ko is not None and ko.value:
            rp = conf.ctx.real(ko.value, base=conf.path.parent)
            if rp.is_file() and (is_world_readable(rp) or is_group_readable(rp)):
                ff.append(finding("MYX-124", evidence=ko.value + " mode " + mode_str(rp),
                                  severity="high" if is_world_readable(rp) else "medium",
                                  **_loc(ko, conf)))
        for nm, path, o in log_paths(conf):
            rp = conf.ctx.real(path)
            cand = [rp]
            if nm in ("log_bin", "relay_log") and rp.parent.is_dir():
                try:
                    cand = sorted(rp.parent.glob(rp.name + ".0*"))[:3] or [rp]
                except OSError:
                    cand = [rp]
            for c in cand:
                if c.is_file() and is_world_readable(c):
                    ff.append(finding("MYX-125", evidence=nm + " " + conf.ctx.display(c) + " mode " +
                                      mode_str(c), file=o.file, line=o.line))
                    break
    return ff

# ═══════════════════════════════════════════════════════════════
# CHECKS — HARDENING
# ═══════════════════════════════════════════════════════════════

def check_hardening(conf: MyCnf) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if not conf.has_server():
        return ff
    u = conf.sv("user")
    if u is not None and u.value.strip().lower() in ("root", "0"):
        ff.append(finding("MYX-140", evidence=_ev(u), **_loc(u, conf)))
    for o in conf.safe_opts():
        if o.name == "user" and o.value.strip().lower() in ("root", "0"):
            ff.append(finding("MYX-140", evidence=_ev(o), file=o.file, line=o.line))
    muc = conf.sv("max_user_connections")
    if muc is not None and muc.value.strip() == "0" and is_exposed(conf):
        ff.append(finding("MYX-141", evidence=_ev(muc), **_loc(muc, conf)))
    for nm in ("init_file", "init_connect"):
        o = conf.sv(nm)
        if o is None or not o.value:
            continue
        if nm == "init_connect":
            m = re.search(r"SOURCE\s+(\S+)", o.value, re.I)
            if not m:
                continue
            path = m.group(1)
        else:
            path = o.value
        rp = conf.ctx.real(path, base=conf.path.parent)
        if _SHARED_DIR_RE.match(path) or (rp.exists() and (is_world_writable(rp) or
                                                            is_world_writable(rp.parent))):
            ff.append(finding("MYX-142", evidence=_ev(o), **_loc(o, conf)))
    enc = conf.has_plugin("keyring_file", "keyring_encrypted_file", "keyring_okv", "keyring_vault",
                          "file_key_management", "hashicorp_key_management", "aws_key_management",
                          "component_keyring_file") or conf.sv("default_table_encryption") or \
        conf.sv("innodb_encrypt_tables")
    if enc is None:
        ff.append(finding("MYX-143", evidence="no keyring / key management, no table encryption",
                          file=conf.display))
    for nm, o in conf.plugins():
        if nm in _RISKY_PLUGINS:
            ff.append(finding("MYX-144", evidence=nm + " — " + _RISKY_PLUGINS[nm], file=o.file,
                              line=o.line, severity="high" if "RCE" in _RISKY_PLUGINS[nm] or
                              "any password" in _RISKY_PLUGINS[nm] else "medium"))
    ps = conf.sv("performance_schema")
    if ps is not None and to_bool(ps.value if ps.has_value else "ON") is False:
        ff.append(finding("MYX-145", evidence=_ev(ps), **_loc(ps, conf)))
    return ff

# ═══════════════════════════════════════════════════════════════
# CHECKS — HYGIENE
# ═══════════════════════════════════════════════════════════════

def check_hygiene(conf: MyCnf) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = list(conf.issues)
    if not conf.has_server():
        ff.append(finding("MYX-167", evidence="groups: " + (", ".join(conf.groups) or "(none)"),
                          file=conf.display))
    seen: Dict[str, Opt] = {}
    targets = sorted(_SECURITY_TYPO_TARGETS)
    for o in conf.server_opts():
        prev = seen.get(o.name)
        if prev is not None and prev.value != o.value and (prev.file, prev.line) != (o.file, o.line):
            ff.append(finding("MYX-161", evidence=o.name + ": '" + mask_if_secret(o.name, prev.value) +
                              "' (" + prev.file + ":" + str(prev.line) + ") → '" +
                              mask_if_secret(o.name, o.value) + "'", file=o.file, line=o.line))
        seen[o.name] = o
        base = o.name
        if base in _DEPRECATED:
            ff.append(finding("MYX-146", evidence=o.raw + " — " + _DEPRECATED[base], file=o.file,
                              line=o.line, severity="low" if base in ("expire_logs_days",
                                                                       "query_cache_size",
                                                                       "default_authentication_plugin")
                              else "medium"))
        if base in KNOWN_OPTIONS or base in _SECRET_NAMES or base.startswith("innodb_") or \
                base.startswith("wsrep_") or base.startswith("performance_schema") or \
                base.startswith("validate_password") or "." in base or base in _DEPRECATED:
            continue
        close = difflib.get_close_matches(base, targets, n=1, cutoff=0.86)
        if close and close[0] != base:
            ff.append(finding("MYX-160", evidence=o.raw + " → did you mean " + close[0] + "?",
                              file=o.file, line=o.line,
                              severity="info" if o.loose else "low"))
    return ff
