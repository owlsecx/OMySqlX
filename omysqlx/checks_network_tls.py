from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List
import re

from .knowledge_base import _LOOPBACK_RE, _WEAK_CIPHER_RE, _WEAK_TLS_RE, _WILDCARD_BINDS
from .option_model import MyCnf, _ev, _loc, bind_class, is_exposed, is_networked, tls_configured, tls_disabled, tls_files, tls_state, to_bool
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# CHECKS — NETWORK + TLS
# ═══════════════════════════════════════════════════════════════


def check_network(conf: MyCnf) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    cls = bind_class(conf)
    ba = conf.sv("bind_address")
    sn = conf.sv("skip_networking")
    if cls == "none":
        ff.append(finding("MYX-010", evidence=_ev(sn) if sn else "skip-networking", **_loc(sn, conf)))
    elif cls == "wildcard" and ba is not None:
        ff.append(finding("MYX-001", evidence=_ev(ba), **_loc(ba, conf)))
    elif cls == "public" and ba is not None:
        ff.append(finding("MYX-001", evidence=_ev(ba), title="bind-address on a public interface",
                          **_loc(ba, conf)))
    elif cls == "default":
        ff.append(finding("MYX-003", evidence="bind-address absent in all server groups",
                          file=conf.display))
    if cls in ("wildcard", "public", "default"):
        if not tls_configured(conf) and not conf.sbool("require_secure_transport", False):
            ff.append(finding("MYX-002", evidence="bind=" + (ba.value if ba else "*") +
                              ", tls=" + tls_state(conf), **_loc(ba, conf)))
        ff.append(finding("MYX-004", evidence="bind=" + (ba.value if ba else "(default *)") +
                          ", skip-networking absent", **_loc(ba, conf)))
        port = conf.sv("port")
        if port is not None and port.value.strip() not in ("3306", "0", ""):
            ff.append(finding("MYX-008", evidence=_ev(port), **_loc(port, conf)))
    # X Protocol
    mx = conf.sv("mysqlx")
    mx_on = conf.flavor != "mariadb" and (mx is None or to_bool(mx.value if mx.has_value else "ON")
                                           is not False)
    if mx_on and cls != "none":
        mb = conf.sv("mysqlx_bind_address")
        val = mb.value.strip() if mb is not None else ""
        if mb is not None and val in _WILDCARD_BINDS:
            ff.append(finding("MYX-005", evidence=_ev(mb), **_loc(mb, conf)))
        elif mb is None and conf.flavor == "mysql" and cls in ("wildcard", "public", "default"):
            ff.append(finding("MYX-005", evidence="mysqlx enabled (default), mysqlx_bind_address "
                              "unset → *", file=conf.display, severity="low"))
    aa = conf.sv("admin_address")
    if aa is not None and aa.value and not _LOOPBACK_RE.match(aa.value.strip()):
        ff.append(finding("MYX-006", evidence=_ev(aa), **_loc(aa, conf)))
    if cls not in ("none",) and not conf.sbool("skip_name_resolve", False):
        ff.append(finding("MYX-007", evidence="skip-name-resolve absent", file=conf.display,
                          severity="low" if cls != "loopback" else "info"))
    mce = conf.sv("max_connect_errors")
    if mce is not None:
        try:
            if int(re.sub(r"[^\d]", "", mce.value) or "0") >= 100000:
                ff.append(finding("MYX-009", evidence=_ev(mce), **_loc(mce, conf)))
        except ValueError:
            pass
    return ff

# ═══════════════════════════════════════════════════════════════
# CHECKS — TLS
# ═══════════════════════════════════════════════════════════════

def check_tls(conf: MyCnf) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    net = is_networked(conf)
    dis = tls_disabled(conf)
    tf = tls_files(conf)
    if dis is not None:
        ff.append(finding("MYX-022", evidence=_ev(dis), severity="high" if net else "medium",
                          **_loc(dis, conf)))
    elif not tls_configured(conf):
        if net:
            sev = "high" if is_exposed(conf) else "medium"
            ff.append(finding("MYX-020", evidence="ssl_cert=" + (tf["ssl_cert"].value if tf["ssl_cert"]
                                                                 else "-") +
                              " ssl_key=" + (tf["ssl_key"].value if tf["ssl_key"] else "-"),
                              file=conf.display, severity=sev))
    rst = conf.sv("require_secure_transport")
    if net and not conf.sbool("require_secure_transport", False):
        ff.append(finding("MYX-021", evidence=_ev(rst) if rst else "require_secure_transport unset (OFF)",
                          severity="medium" if is_exposed(conf) else "low", **_loc(rst, conf)))
    tv = conf.sv("tls_version")
    if tv is not None and tv.value and _WEAK_TLS_RE.search(tv.value):
        ff.append(finding("MYX-023", evidence=_ev(tv), **_loc(tv, conf)))
    for o in conf.server_opts():
        if o.name == "ssl_cipher" and o.value:
            parts = [p for p in re.split(r"[:,\s]+", o.value) if p and not p.startswith("!")
                     and not p.startswith("-")]
            bad = [p for p in parts if _WEAK_CIPHER_RE.search(":" + p)]
            if bad:
                ff.append(finding("MYX-024", evidence="ssl_cipher contains " + ",".join(bad[:4]),
                                  file=o.file, line=o.line))
    if tls_configured(conf) and not (tf["ssl_ca"] or tf["ssl_capath"]):
        ff.append(finding("MYX-025", evidence="ssl_ca / ssl_capath unset", file=conf.display))
    for k, o in tf.items():
        if o is None or not o.value:
            continue
        rp = conf.ctx.real(o.value, base=conf.path.parent)
        if (k == "ssl_capath" and not rp.is_dir()) or (k != "ssl_capath" and not rp.exists()):
            ff.append(finding("MYX-026", evidence=_ev(o) + " → not found", file=o.file, line=o.line,
                              severity="medium" if conf.ctx.root or Path(o.value).is_absolute()
                              else "low"))
    for o in conf.client_opts():
        if o.name == "ssl_mode" and o.value.strip().upper() == "DISABLED":
            ff.append(finding("MYX-027", evidence=_ev(o), file=o.file, line=o.line))
        elif o.name == "ssl" and o.has_value and to_bool(o.value) is False:
            ff.append(finding("MYX-027", evidence=_ev(o), file=o.file, line=o.line))
    if net and tls_configured(conf) and conf.sbool("require_secure_transport", False):
        ff.append(finding("MYX-028", evidence="ssl_cert + ssl_key + require_secure_transport=ON",
                          file=conf.display))
    return ff
