from __future__ import annotations

from pathlib import Path
from typing import List, Optional, Set
import glob
import os
import re

from .config import CONFIG
from .option_model import MyCnf

# ═══════════════════════════════════════════════════════════════
# DISCOVERY
# ═══════════════════════════════════════════════════════════════


_CONF_GLOBS: List[str] = [
    "etc/my.cnf", "etc/mysql/my.cnf", "etc/mysql/mariadb.cnf", "etc/mysql/mysql.cnf",
    "etc/mysql/debian.cnf", "etc/my.cnf.d/*.cnf", "etc/mysql/conf.d/*.cnf",
    "etc/mysql/mysql.conf.d/*.cnf", "etc/mysql/mariadb.conf.d/*.cnf",
    "usr/etc/my.cnf", "usr/local/etc/my.cnf", "usr/local/etc/my.cnf.d/*.cnf",
    "usr/local/mysql/my.cnf", "usr/local/mysql/etc/my.cnf", "opt/*/my.cnf", "opt/*/etc/my.cnf",
    "var/lib/mysql/my.cnf", "etc/percona-server.conf.d/*.cnf",
    "ProgramData/MySQL/*/my.ini", "Program Files/MySQL/*/my.ini", "Program Files/MariaDB*/data/my.ini",
    "my.cnf", "my.ini",
]
_WALK_DIRS: List[str] = ["etc", "opt", "srv", "usr/local/etc", "docker", "data"]
_SKIP_DIRS: Set[str] = {"proc", "sys", "dev", "node_modules", ".git", "site-packages", "__pycache__"}
_NAME_RE = re.compile(r"^(my|mysqld|mariadb|server|client|50-server|50-client|mysql-clients|"
                      r"[\w.-]*(mysql|mariadb|galera|replica|repl)[\w.-]*)\.(cnf|ini)$", re.I)
_TOP_NAMES = {"my.cnf", "my.ini", "mariadb.cnf", "mysql.cnf"}

def looks_like_mycnf(p: Path) -> bool:
    try:
        if p.stat().st_size > 2 * 1024 * 1024:
            return False
        head = p.read_text(encoding="utf-8", errors="replace")[:8192]
    except OSError:
        return False
    return bool(re.search(r"^\s*\[(mysqld\S*|server|mariadb\S*|client\S*|mysql\S*|galera|"
                          r"mysqld_safe)\]", head, re.M | re.I)) or \
        bool(re.search(r"^\s*!include(dir)?\s", head, re.M))

def discover(root: Path, limit: Optional[int] = None) -> List[Path]:
    limit = limit or int(CONFIG.get("max_files", 400))
    seen: Set[str] = set()
    found: List[Path] = []

    def add(p: Path) -> None:
        try:
            k = str(p.resolve())
        except OSError:
            k = str(p)
        if k in seen or not p.is_file():
            return
        seen.add(k)
        if looks_like_mycnf(p):
            found.append(p)

    for g in _CONF_GLOBS:
        for m in sorted(glob.glob(str(root / g))):
            add(Path(m))
            if len(found) >= limit:
                return found
    for sub in _WALK_DIRS:
        top = root / sub
        if not top.is_dir():
            continue
        base_depth = len(top.parts)
        for dirpath, dirnames, filenames in os.walk(top, followlinks=False):
            if len(Path(dirpath).parts) - base_depth >= 5:
                dirnames[:] = []
            dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
            for fn in filenames:
                if _NAME_RE.match(fn):
                    add(Path(dirpath) / fn)
                    if len(found) >= limit:
                        return found
    return found

def drop_fragments(confs: List[MyCnf]) -> List[MyCnf]:
    """Remove files that are only included by another discovered config."""
    included: Set[str] = set()
    for c in confs:
        for real, _ in c.files[1:]:
            try:
                included.add(str(real.resolve()))
            except OSError:
                pass
    keep = []
    for c in confs:
        try:
            k = str(c.path.resolve())
        except OSError:
            k = str(c.path)
        if k not in included:
            keep.append(c)
    return keep or confs
