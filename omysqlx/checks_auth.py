from __future__ import annotations

from typing import Any, Dict, List

from .knowledge_base import _SERVER_GROUP_RE
from .option_model import MyCnf, _ev, _loc, is_networked, is_secret_name, secret_weakness, to_bool
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# CHECKS — AUTHENTICATION
# ═══════════════════════════════════════════════════════════════


def check_auth(conf: MyCnf) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    srv = conf.has_server()
    for name in ("default_authentication_plugin", "authentication_policy"):
        o = conf.sv(name)
        if o is not None and "mysql_native_password" in o.value.lower().split(",")[0]:
            ff.append(finding("MYX-040", evidence=_ev(o), **_loc(o, conf)))
    o = conf.sv("mysql_native_password")
    if o is not None and to_bool(o.value if o.has_value else "ON") and conf.flavor == "mysql":
        ff.append(finding("MYX-040", evidence=_ev(o) + " (re-enabled on 8.4+)",
                          severity="low", **_loc(o, conf)))
    o = conf.sv("old_passwords")
    if o is not None and o.value.strip() not in ("0", "", "OFF", "off"):
        ff.append(finding("MYX-041", evidence=_ev(o), **_loc(o, conf)))
    o = conf.sv("secure_auth")
    if o is not None and to_bool(o.value if o.has_value else "ON") is False:
        ff.append(finding("MYX-042", evidence=_ev(o), **_loc(o, conf)))
    o = conf.sv("skip_grant_tables")
    if o is not None and to_bool(o.value if o.has_value else "ON") is not False:
        ff.append(finding("MYX-045", evidence=_ev(o), **_loc(o, conf)))
    if srv:
        pw = conf.has_plugin("validate_password", "component_validate_password",
                             "simple_password_check", "cracklib_password_check",
                             "password_reuse_check")
        vp_opts = [x for x in conf.server_opts() if x.name.startswith("validate_password.")
                   or x.name.startswith("simple_password_check")]
        if pw is None and not vp_opts:
            ff.append(finding("MYX-043", evidence="no validate_password / simple_password_check / "
                              "cracklib_password_check", file=conf.display))
        else:
            pol = conf.sv("validate_password.policy")
            if pol is not None and pol.value.strip().upper() in ("0", "LOW"):
                ff.append(finding("MYX-044", evidence=_ev(pol), **_loc(pol, conf)))
            for nm in ("validate_password.length", "simple_password_check_minimal_length"):
                ln = conf.sv(nm)
                if ln is not None:
                    try:
                        if int(ln.value) < 12:
                            ff.append(finding("MYX-044", evidence=_ev(ln), **_loc(ln, conf)))
                    except ValueError:
                        pass
        dpl = conf.sv("default_password_lifetime")
        if dpl is None or dpl.value.strip() in ("0", ""):
            ff.append(finding("MYX-048", evidence=_ev(dpl) if dpl else "default_password_lifetime unset",
                              **_loc(dpl, conf)))
        thr = conf.has_plugin("connection_control") or conf.sv("max_password_errors") or \
            conf.sv("connection_control_failed_connections_threshold")
        if thr is None and is_networked(conf):
            ff.append(finding("MYX-049", evidence="connection_control / max_password_errors unset",
                              file=conf.display))
        sock = conf.has_plugin("unix_socket", "auth_socket")
        if sock is not None:
            ff.append(finding("MYX-051", evidence=_ev(sock), **_loc(sock, conf)))
    # passwords anywhere
    for o in conf.opts:
        if not is_secret_name(o.name) or o.name in ("master_password", "wsrep_sst_auth"):
            continue
        if not o.has_value:
            continue  # bare `password` = prompt interactively
        if o.value == "":
            ff.append(finding("MYX-050", evidence=_ev(o), file=o.file, line=o.line))
            continue
        sev = "high" if _SERVER_GROUP_RE.match(o.group) else "medium"
        ff.append(finding("MYX-046", evidence=_ev(o), file=o.file, line=o.line, severity=sev))
        why = secret_weakness(o.value)
        if why:
            ff.append(finding("MYX-047", evidence=_ev(o) + " — " + why, file=o.file, line=o.line))
    return ff
