from __future__ import annotations

from typing import Any, Dict, List

from .knowledge_base import _SHARED_DIR_RE
from .option_model import MyCnf, _ev, _loc, _norm_dir, flavor_default, is_exposed, to_bool
from .path_helpers import is_group_writable, is_world_writable, mode_str
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# CHECKS — DANGEROUS FEATURES
# ═══════════════════════════════════════════════════════════════


def check_features(conf: MyCnf) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if conf.has_server():
        o = conf.sv("local_infile")
        if o is not None:
            if to_bool(o.value if o.has_value else "ON") is not False:
                ff.append(finding("MYX-060", evidence=_ev(o), **_loc(o, conf)))
        elif flavor_default(conf, "local_infile") == "ON":
            ff.append(finding("MYX-067", evidence="local_infile unset; " + conf.flavor +
                              " default ON", file=conf.display))
        o = conf.sv("symbolic_links")
        if o is not None:
            if to_bool(o.value if o.has_value else "ON") is not False:
                ff.append(finding("MYX-061", evidence=_ev(o), **_loc(o, conf)))
        elif flavor_default(conf, "symbolic_links") == "ON":
            ff.append(finding("MYX-068", evidence="symbolic-links unset; " + conf.flavor +
                              " default ON", file=conf.display))
        o = conf.sv("secure_file_priv")
        if o is None:
            ff.append(finding("MYX-063", evidence="secure_file_priv unset", file=conf.display))
        else:
            v = _norm_dir(o.value)
            if v == "" and o.value.strip().upper() != "NULL":
                ff.append(finding("MYX-062", evidence=_ev(o) if o.has_value else
                                  "[" + o.group + "] secure_file_priv (no value → empty)",
                                  **_loc(o, conf)))
            elif v.upper() != "NULL":
                rp = conf.ctx.real(v)
                if _SHARED_DIR_RE.match(v) or v == "/" or (rp.is_dir() and is_world_writable(rp)):
                    ff.append(finding("MYX-064", evidence=_ev(o) + (" (mode " + mode_str(rp) + ")"
                                                                     if rp.is_dir() else ""),
                                      **_loc(o, conf)))
        o = conf.sv("allow_suspicious_udfs")
        if o is not None and to_bool(o.value if o.has_value else "ON") is not False:
            ff.append(finding("MYX-065", evidence=_ev(o), **_loc(o, conf)))
        o = conf.sv("plugin_dir")
        if o is not None and o.value:
            v = _norm_dir(o.value)
            rp = conf.ctx.real(v)
            if _SHARED_DIR_RE.match(v) or (rp.is_dir() and (is_world_writable(rp) or
                                                             is_group_writable(rp))):
                ff.append(finding("MYX-066", evidence=_ev(o) + (" (mode " + mode_str(rp) + ")"
                                                                 if rp.is_dir() else ""),
                                  **_loc(o, conf)))
        o = conf.sv("sql_mode")
        if o is not None and "STRICT_ALL_TABLES" not in o.value.upper() and \
                "STRICT_TRANS_TABLES" not in o.value.upper():
            ff.append(finding("MYX-069", evidence=_ev(o), **_loc(o, conf)))
        if not conf.sbool("skip_show_database", False) and is_exposed(conf):
            ff.append(finding("MYX-071", evidence="skip-show-database absent", file=conf.display,
                              severity="info"))
    for o in conf.client_opts():
        if o.name == "local_infile" and to_bool(o.value if o.has_value else "ON") is True:
            ff.append(finding("MYX-070", evidence=_ev(o), file=o.file, line=o.line))
    for o in conf.safe_opts():
        if o.name in ("malloc_lib", "ledir", "mysqld", "flush_caches", "numa_interleave") and \
                o.name != "flush_caches" and o.name != "numa_interleave":
            ff.append(finding("MYX-072", evidence=_ev(o), file=o.file, line=o.line,
                              severity="medium" if o.value.startswith("/tmp") or
                              _SHARED_DIR_RE.match(o.value) else "low"))
    return ff
