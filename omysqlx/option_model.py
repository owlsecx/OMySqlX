from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import quote
import math
import os
import re

from .config import CONFIG
from .knowledge_base import _ALIASES, _CLIENT_GROUP_RE, _COMMON_PASSWORDS, _FLAVOR_DEFAULTS, _LITERAL_SKIP, _LOOPBACK_RE, _PRIVATE_RE, _SAFE_GROUP_RE, _SERVER_GROUP_RE, _SKIP_NEGATES, _WILDCARD_BINDS
from .path_helpers import Ctx
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# OPTION-FILE PARSER + DERIVED STATE  (my_load_defaults / mysys semantics)
# ═══════════════════════════════════════════════════════════════


_TRUE = {"1", "on", "true", "yes", "enable", "enabled", "force", "force_plus_permanent"}
_FALSE = {"0", "off", "false", "no", "disable", "disabled", "null", ""}

def to_bool(v: Optional[str]) -> Optional[bool]:
    if v is None:
        return None
    s = v.strip().strip("'\"").lower()
    if s in _TRUE:
        return True
    if s in ("0", "off", "false", "no", "disable", "disabled"):
        return False
    try:
        return int(s) != 0
    except ValueError:
        return None

def norm_name(raw: str) -> str:
    return raw.strip().lower().replace("-", "_")

_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "s": " ", "\"": "\"", "'": "'",
            "\\": "\\"}

def unquote_value(v: str) -> str:
    """Strip trailing comments and quotes; process mysys escape sequences."""
    v = v.strip()
    out: List[str] = []
    quote = ""
    i = 0
    while i < len(v):
        ch = v[i]
        if quote:
            if ch == "\\" and i + 1 < len(v):
                out.append(_ESCAPES.get(v[i + 1], "\\" + v[i + 1]))
                i += 2
                continue
            if ch == quote:
                quote = ""
                i += 1
                continue
            out.append(ch)
        else:
            if ch in ("\"", "'") and not "".join(out).strip():
                quote = ch
                out = []
            elif ch == "#" or (ch == ";" and (i == 0 or v[i - 1] in " \t")):
                break
            elif ch == "\\" and i + 1 < len(v):
                out.append(_ESCAPES.get(v[i + 1], "\\" + v[i + 1]))
                i += 1
            else:
                out.append(ch)
        i += 1
    return "".join(out).strip()

class Opt:
    """One option occurrence."""
    __slots__ = ("raw", "name", "value", "has_value", "group", "file", "line", "loose", "text")

    def __init__(self, raw: str, name: str, value: str, has_value: bool, group: str,
                 file: str, line: int, loose: bool, text: str) -> None:
        self.raw, self.name, self.value, self.has_value = raw, name, value, has_value
        self.group, self.file, self.line, self.loose, self.text = group, file, line, loose, text

    def where(self) -> Tuple[str, int]:
        return self.file, self.line

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "value": mask_if_secret(self.name, self.value),
                "group": self.group, "file": self.file, "line": self.line}

_SECRET_NAMES: Set[str] = {"password", "master_password", "wsrep_sst_auth", "ssl_key_password",
                           "tls_key_password", "server_audit_password", "keyring_okv_password",
                           "sst_password", "passwd", "pass"}

def is_secret_name(name: str) -> bool:
    return name in _SECRET_NAMES or name.endswith("_password") or name.endswith("_passwd")

def mask_secret(s: str) -> str:
    if CONFIG.get("show_pass", False):
        return s
    if not s:
        return "(empty)"
    if len(s) <= 4:
        return "****"
    return s[:2] + "*" * min(10, len(s) - 3) + s[-1:]

def mask_if_secret(name: str, value: str) -> str:
    if is_secret_name(name):
        if name == "wsrep_sst_auth" and ":" in value:
            u, _, p = value.partition(":")
            return u + ":" + mask_secret(p)
        return mask_secret(value)
    return value

class MyCnf:
    """A parsed MySQL / MariaDB option file with include chains resolved."""

    def __init__(self, path: Path, ctx: Ctx) -> None:
        self.path = path
        self.ctx = ctx
        self.display = ctx.display(path)
        self.opts: List[Opt] = []
        self.files: List[Tuple[Path, str]] = []
        self.groups: List[str] = []
        self.issues: List[Dict[str, Any]] = []
        self.flavor = "unknown"
        self.flavor_why = ""
        self._seen: Set[str] = set()

    # ── loading ───────────────────────────────────────────────
    def load(self) -> "MyCnf":
        self._parse(self.path, 0)
        self.flavor, self.flavor_why = detect_flavor(self)
        forced = CONFIG.get("assume_flavor", "auto")
        if forced in ("mysql", "mariadb"):
            self.flavor, self.flavor_why = forced, "forced by settings"
        return self

    def _parse(self, p: Path, depth: int) -> None:
        try:
            key = str(p.resolve())
        except OSError:
            key = str(p)
        if key in self._seen:
            return
        if depth > int(CONFIG.get("max_depth", 8)):
            self.issues.append(finding("MYX-168", evidence=self.ctx.display(p), file=self.display))
            return
        self._seen.add(key)
        disp = self.ctx.display(p)
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            self.issues.append(finding("MYX-162", evidence=disp + " (" + e.strerror + ")" if
                                       e.strerror else disp, file=self.display))
            return
        self.files.append((p, disp))
        group = ""
        for n, raw_line in enumerate(text.splitlines(), 1):
            line = raw_line.strip()
            if line.startswith("\ufeff"):
                line = line[1:]
            if not line or line[0] in "#;":
                continue
            low = line.lower()
            if low.startswith("!include") and not low.startswith("!includedir"):
                tgt = line[len("!include"):].strip().strip("'\"")
                if CONFIG.get("follow_includes", True):
                    self._include_file(tgt, p, disp, n, depth)
                continue
            if low.startswith("!includedir"):
                tgt = line[len("!includedir"):].strip().strip("'\"")
                if CONFIG.get("follow_includes", True):
                    self._include_dir(tgt, p, disp, n, depth)
                continue
            if line.startswith("["):
                m = re.match(r"^\[\s*([^\]]+?)\s*\]\s*([#;].*)?$", line)
                if not m:
                    self.issues.append(finding("MYX-163", evidence=line[:80], file=disp, line=n))
                    continue
                group = m.group(1).lower()
                if group not in self.groups:
                    self.groups.append(group)
                continue
            if not group:
                self.issues.append(finding("MYX-164", evidence=line[:80], file=disp, line=n))
                continue
            m = re.match(r"^([A-Za-z0-9_.\-]+)\s*(=\s*(.*))?$", line)
            if not m:
                self.issues.append(finding("MYX-163", evidence=line[:80], file=disp, line=n))
                continue
            raw_name = m.group(1)
            has_value = m.group(2) is not None
            value = unquote_value(m.group(3) or "") if has_value else ""
            self._add(raw_name, value, has_value, group, disp, n, line)

    def _add(self, raw_name: str, value: str, has_value: bool, group: str, disp: str,
             n: int, text: str) -> None:
        name = norm_name(raw_name)
        loose = False
        if name.startswith("loose_"):
            loose = True
            name = name[6:]
        # canonicalise boolean prefixes
        if name in _SKIP_NEGATES:
            canon, val, hv = _SKIP_NEGATES[name], "OFF", True
            self.opts.append(Opt(raw_name, name, value or "ON", has_value, group, disp, n, loose, text))
            name, value, has_value = canon, val, hv
        elif name.startswith("skip_") and name not in _LITERAL_SKIP:
            name, value, has_value = name[5:], "OFF", True
        elif name.startswith("disable_") and name not in ("disable_log_bin",):
            name, value, has_value = name[8:], "OFF", True
        elif name == "disable_log_bin":
            self.opts.append(Opt(raw_name, name, "ON", False, group, disp, n, loose, text))
            name, value, has_value = "log_bin", "OFF", True
        elif name.startswith("enable_") and name not in ("enable_local_infile",):
            name, value, has_value = name[7:], "ON", True
        name = _ALIASES.get(name, name)
        if name.startswith("validate_password_") and "." not in name:
            name = "validate_password." + name[len("validate_password_"):]
        self.opts.append(Opt(raw_name, name, value, has_value, group, disp, n, loose, text))

    def _resolve_inc(self, tgt: str, cur: Path) -> Path:
        if not tgt:
            return Path("")
        rp = self.ctx.real(tgt, base=cur.parent)
        return rp

    def _include_file(self, tgt: str, cur: Path, disp: str, n: int, depth: int) -> None:
        rp = self._resolve_inc(tgt, cur)
        if not tgt or not rp.is_file():
            self.issues.append(finding("MYX-162", evidence="!include " + tgt, file=disp, line=n))
            return
        self._parse(rp, depth + 1)

    def _include_dir(self, tgt: str, cur: Path, disp: str, n: int, depth: int) -> None:
        rp = self._resolve_inc(tgt, cur)
        if not tgt or not rp.is_dir():
            self.issues.append(finding("MYX-162", evidence="!includedir " + tgt, file=disp, line=n))
            return
        try:
            names = sorted(os.listdir(rp))
        except OSError:
            self.issues.append(finding("MYX-162", evidence="!includedir " + tgt + " (unreadable)",
                                       file=disp, line=n))
            return
        for fn in names:
            # mysys reads *.cnf (and *.ini on Windows) from an !includedir
            if fn.lower().endswith(".cnf") or fn.lower().endswith(".ini"):
                fp = rp / fn
                if fp.is_file():
                    self._parse(fp, depth + 1)

    # ── queries ───────────────────────────────────────────────
    def server_groups(self) -> List[str]:
        return [g for g in self.groups if _SERVER_GROUP_RE.match(g)]

    def has_server(self) -> bool:
        return bool(self.server_groups())

    def in_groups(self, pred: Any) -> List[Opt]:
        return [o for o in self.opts if pred(o.group)]

    def server_opts(self) -> List[Opt]:
        return self.in_groups(lambda g: bool(_SERVER_GROUP_RE.match(g)))

    def client_opts(self) -> List[Opt]:
        return self.in_groups(lambda g: bool(_CLIENT_GROUP_RE.match(g)))

    def safe_opts(self) -> List[Opt]:
        return self.in_groups(lambda g: bool(_SAFE_GROUP_RE.match(g)))

    def effective(self) -> Dict[str, Opt]:
        eff: Dict[str, Opt] = {}
        for o in self.server_opts():
            eff[o.name] = o
        return eff

    def sv(self, name: str) -> Optional[Opt]:
        """Effective server option (last wins)."""
        last = None
        for o in self.opts:
            if o.name == name and _SERVER_GROUP_RE.match(o.group):
                last = o
        return last

    def sval(self, name: str, default: Optional[str] = None) -> Optional[str]:
        o = self.sv(name)
        if o is None:
            return default
        if not o.has_value:
            return "ON"
        return o.value

    def sbool(self, name: str, default: Optional[bool] = None) -> Optional[bool]:
        o = self.sv(name)
        if o is None:
            return default
        if not o.has_value:
            return True
        b = to_bool(o.value)
        return default if b is None else b

    def all_named(self, name: str) -> List[Opt]:
        return [o for o in self.opts if o.name == name]

    def plugins(self) -> List[Tuple[str, Opt]]:
        """Plugins requested via plugin_load / plugin_load_add / early_plugin_load."""
        out: List[Tuple[str, Opt]] = []
        for o in self.server_opts():
            if o.name in ("plugin_load", "plugin_load_add", "early_plugin_load"):
                for part in re.split(r"[;,]", o.value):
                    part = part.strip()
                    if not part:
                        continue
                    lib = part.split("=", 1)[-1].strip()
                    base = re.sub(r"\.(so|dll)$", "", Path(lib).name, flags=re.I).lower()
                    nm = part.split("=", 1)[0].strip().lower() if "=" in part else base
                    out.append((nm, o))
                    if base != nm:
                        out.append((base, o))
            elif o.name in ("validate_password", "simple_password_check",
                            "cracklib_password_check", "server_audit", "audit_log",
                            "connection_control", "file_key_management", "unix_socket",
                            "auth_socket", "keyring_file", "ed25519") and to_bool(
                                o.value if o.has_value else "ON") is not False:
                out.append((o.name, o))
        return out

    def has_plugin(self, *names: str) -> Optional[Opt]:
        want = {n.lower() for n in names}
        for nm, o in self.plugins():
            if nm in want or any(nm.startswith(w) for w in want):
                return o
        return None

    def summary(self) -> Dict[str, Any]:
        return {
            "flavor": self.flavor, "files": [d for _, d in self.files],
            "groups": self.groups, "server_groups": self.server_groups(),
            "bind_address": self.sval("bind_address", "(default *)"),
            "port": self.sval("port", "3306"),
            "skip_networking": bool(self.sbool("skip_networking", False)),
            "tls": tls_state(self), "auth_plugin": auth_plugin(self),
            "local_infile": str(self.sval("local_infile", "(default)")),
            "secure_file_priv": self.sval("secure_file_priv", "(default)"),
            "log_bin": log_bin_state(self), "general_log": bool(self.sbool("general_log", False)),
            "datadir": self.sval("datadir", "(default)"),
            "replica": is_replica(self), "galera": bool(self.sbool("wsrep_on", False)),
        }

def detect_flavor(conf: MyCnf) -> Tuple[str, str]:
    pstr = " ".join(d for _, d in conf.files).lower()
    for g in conf.groups:
        if g.startswith("mariadb") or g == "galera":
            return "mariadb", "group [" + g + "]"
    names = {o.name for o in conf.opts}
    maria = names & {"wsrep_on", "wsrep_provider", "aria_pagecache_buffer_size", "server_audit_logging",
                     "simple_password_check_minimal_length", "innodb_encrypt_tables",
                     "encrypt_binlog", "max_password_errors", "wsrep_sst_method",
                     "file_key_management_filename", "log_warnings", "thread_pool_size"}
    mysql = names & {"mysqlx", "mysqlx_bind_address", "authentication_policy",
                     "default_authentication_plugin", "binlog_encryption", "admin_address",
                     "validate_password.policy", "validate_password.length",
                     "log_error_verbosity", "binlog_expire_logs_seconds",
                     "default_table_encryption", "caching_sha2_password_auto_generate_rsa_keys"}
    if "mariadb" in pstr:
        return "mariadb", "path contains 'mariadb'"
    if maria and not mysql:
        return "mariadb", "options " + ", ".join(sorted(maria)[:3])
    if mysql and not maria:
        return "mysql", "options " + ", ".join(sorted(mysql)[:3])
    if "mysql.conf.d" in pstr or "mysqld.cnf" in pstr:
        return "mysql", "Debian/Ubuntu mysql.conf.d layout"
    return "unknown", "no flavour-specific evidence"

# ═══════════════════════════════════════════════════════════════
# DERIVED STATE
# ═══════════════════════════════════════════════════════════════

def flavor_default(conf: MyCnf, name: str) -> str:
    d = _FLAVOR_DEFAULTS.get(name)
    if not d:
        return ""
    if conf.flavor == "mariadb":
        return d[1]
    if conf.flavor == "mysql":
        return d[0]
    # unknown: assume the less safe of the two for exposure-style options
    return d[1] if name in ("local_infile", "symbolic_links") else d[0]

def bind_list(conf: MyCnf) -> List[str]:
    v = conf.sval("bind_address")
    if v is None:
        return []
    return [x.strip() for x in v.split(",") if x.strip()]

def bind_class(conf: MyCnf) -> str:
    """Return none | loopback | private | public | wildcard | default."""
    if conf.sbool("skip_networking", False):
        return "none"
    binds = bind_list(conf)
    if not binds:
        return "default"
    cls = "loopback"
    for b in binds:
        if b in _WILDCARD_BINDS:
            return "wildcard"
        if _LOOPBACK_RE.match(b):
            continue
        if _PRIVATE_RE.match(b):
            cls = "private" if cls == "loopback" else cls
        else:
            cls = "public"
    return cls

def is_networked(conf: MyCnf) -> bool:
    return bind_class(conf) not in ("none", "loopback")

def is_exposed(conf: MyCnf) -> bool:
    return bind_class(conf) in ("wildcard", "public", "default")

def tls_files(conf: MyCnf) -> Dict[str, Optional[Opt]]:
    return {k: conf.sv(k) for k in ("ssl_cert", "ssl_key", "ssl_ca", "ssl_capath")}

def tls_disabled(conf: MyCnf) -> Optional[Opt]:
    o = conf.sv("ssl")
    if o is not None and o.has_value and to_bool(o.value) is False:
        return o
    o = conf.sv("have_ssl")
    if o is not None and o.value.strip().upper() in ("DISABLED", "NO", "0", "OFF"):
        return o
    o = conf.sv("tls_version")
    if o is not None and o.has_value and o.value.strip() == "":
        return o
    return None

def tls_configured(conf: MyCnf) -> bool:
    tf = tls_files(conf)
    return bool(tf["ssl_cert"] and tf["ssl_key"] and tf["ssl_cert"].value and tf["ssl_key"].value) \
        and tls_disabled(conf) is None

def tls_state(conf: MyCnf) -> str:
    if tls_disabled(conf):
        return "disabled"
    if tls_configured(conf):
        return "required" if conf.sbool("require_secure_transport", False) else "optional"
    return "none"

def auth_plugin(conf: MyCnf) -> str:
    o = conf.sv("authentication_policy")
    if o is not None and o.value:
        first = o.value.split(",")[0].strip()
        if first and first != "*":
            return first
    o = conf.sv("default_authentication_plugin")
    if o is not None and o.value:
        return o.value.strip()
    return "(default)"

def log_bin_state(conf: MyCnf) -> str:
    o = conf.sv("log_bin")
    if o is None:
        return "default-" + flavor_default(conf, "log_bin").lower()
    if not o.has_value:
        return "on"
    b = to_bool(o.value)
    if b is False:
        return "off"
    return "on"

def is_replica(conf: MyCnf) -> bool:
    names = {o.name for o in conf.server_opts()}
    if names & {"master_host", "relay_log", "replicate_do_db", "replicate_ignore_db",
                "replicate_do_table", "replicate_wild_do_table", "replicate_ignore_table",
                "replicate_wild_ignore_table", "master_ssl", "master_user",
                "skip_replica_start", "slave_parallel_workers", "replica_parallel_workers",
                "log_slave_updates", "log_replica_updates", "slave_net_timeout",
                "replica_net_timeout", "master_connect_retry"}:
        return True
    return False

def secret_weakness(s: str, min_len: Optional[int] = None) -> Optional[str]:
    min_len = min_len or int(CONFIG.get("min_pass_length", 14))
    low = s.lower()
    if not s:
        return "empty"
    if low in _COMMON_PASSWORDS:
        return "well-known / default password"
    if re.sub(r"[\d!@#$%^&*._-]+$", "", low) in _COMMON_PASSWORDS:
        return "common word with trivial suffix"
    if len(set(s)) <= 2:
        return "repeated characters"
    if len(s) < min_len:
        return "shorter than " + str(min_len) + " characters"
    classes = sum(1 for rx in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]") if re.search(rx, s))
    if classes < 2 and len(s) < 24:
        return "single character class"
    if shannon_bits(s) < 40:
        return "low entropy (~" + str(int(shannon_bits(s))) + " bits)"
    return None

def shannon_bits(s: str) -> float:
    if not s:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    h = -sum((c / len(s)) * math.log2(c / len(s)) for c in freq.values())
    return h * len(s)

def charset_bits(s: str) -> float:
    pool = 0
    for rx, n in ((r"[a-z]", 26), (r"[A-Z]", 26), (r"\d", 10), (r"[^A-Za-z0-9]", 33)):
        if re.search(rx, s):
            pool += n
    return len(s) * math.log2(pool) if pool else 0.0

def _norm_dir(d: str) -> str:
    d = (d or "").strip().strip("'\"")
    if len(d) > 1:
        d = d.rstrip("/")
    return d

def _loc(o: Optional[Opt], conf: MyCnf) -> Dict[str, Any]:
    if o is None:
        return {"file": conf.display, "line": 0}
    return {"file": o.file, "line": o.line}

def _ev(o: Opt) -> str:
    v = mask_if_secret(o.name, o.value) if o.has_value else ""
    return "[" + o.group + "] " + o.raw + (" = " + v if o.has_value else "")
