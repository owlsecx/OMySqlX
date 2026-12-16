from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List
import stat

from .option_model import MyCnf, _ev, is_secret_name, secret_weakness, to_bool
from .path_helpers import Ctx, file_mode, is_group_readable, is_world_readable, mode_str
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# HOST-LEVEL CHECKS — ~/.my.cnf, .mylogin.cnf, history
# ═══════════════════════════════════════════════════════════════


def home_dirs(base: Path) -> List[Path]:
    cands = [base / "root"]
    if (base / "home").is_dir():
        try:
            cands += sorted((base / "home").iterdir())
        except OSError:
            pass
    return [c for c in cands if c.is_dir()]

def check_user_files(ctx: Ctx) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    base = ctx.root or Path("/")
    dirs = home_dirs(base)
    if not ctx.root:
        h = Path.home()
        if h not in dirs and h.is_dir():
            dirs.append(h)
    for d in dirs:
        mc = d / ".my.cnf"
        if mc.is_file():
            try:
                c = MyCnf(mc, ctx).load()
            except Exception:
                continue
            disp = ctx.display(mc)
            sec = [o for o in c.opts if is_secret_name(o.name) and o.has_value and o.value]
            m = file_mode(mc) or 0
            if sec and m & (stat.S_IRGRP | stat.S_IROTH):
                ff.append(finding("MYX-123", evidence=disp + " mode " + mode_str(mc) + " holds " +
                                  ", ".join(sorted({o.raw for o in sec})), file=disp,
                                  line=sec[0].line, severity="high" if m & stat.S_IROTH else "medium"))
            for o in sec:
                why = secret_weakness(o.value)
                if why:
                    ff.append(finding("MYX-047", evidence=_ev(o) + " — " + why, file=disp,
                                      line=o.line, severity="medium"))
            for o in c.client_opts():
                if o.name == "local_infile" and to_bool(o.value if o.has_value else "ON"):
                    ff.append(finding("MYX-070", evidence=_ev(o), file=disp, line=o.line))
        for nm in (".mylogin.cnf", ".mysql_history", ".mariadb_history"):
            p = d / nm
            if p.is_file() and not p.is_symlink() and (is_world_readable(p) or is_group_readable(p)):
                ff.append(finding("MYX-127", evidence=ctx.display(p) + " mode " + mode_str(p),
                                  file=ctx.display(p)))
    return ff
