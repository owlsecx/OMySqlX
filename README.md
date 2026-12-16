<h1 align="center">🦉 OMySqlX</h1>

<p align="center"><b>Offline MySQL / MariaDB Configuration Auditor</b><br/>
option files (my.cnf) · bind-address · TLS · auth · LOCAL INFILE · logging · replication · CIS Benchmark</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OMySqlX/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit only databases you own or are explicitly permitted to assess. Unauthorised use is illegal.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · pure Python standard library · no runtime dependencies.

OMySqlX audits MySQL / MariaDB server configuration from disk, strictly
read-only. An option-file parser that mirrors `my_load_defaults` / mysys
semantics — `!include` / `!includedir`, option groups, `[mysqld]` vs
`[mariadb]`, escaping — resolves the effective configuration, which is then
checked for network exposure (`bind-address`, `skip-networking`), TLS,
authentication (plugins, `skip-grant-tables`, `LOCAL INFILE`,
`secure-file-priv`), dangerous features, logging & forensics, replication /
Galera, file permissions, hardening and hygiene, plus host-level files
(`~/.my.cnf`, `.mylogin.cnf`, shell history). Each finding maps to the CIS
Benchmark, a CWE and a MITRE ATT&CK technique, is scored into an A–F grade, and
can be exported as TXT / Markdown / JSON / CSV / SARIF.

## 💭 Why I built this

MySQL's configuration is deceptively layered — multiple option files, includes,
and group overrides decide the real settings, and a single `skip-grant-tables`
or an empty `secure-file-priv` is game over. I wanted a tool that resolves the
effective config exactly the way the server does, checks it against the CIS
benchmark, catches the host-level footguns (`.mylogin.cnf`, a password in
`~/.my.cnf`), and produces a gradeable report — all offline, no DB connection.

## ✨ Features

- **Option-file parser** — `my_load_defaults` / mysys semantics (`!include`,
  `!includedir`, groups, flavors), builds the derived effective state
- **Network** — `bind-address`, `skip-networking`, port exposure
- **TLS**, **authentication** — auth plugins, `skip-grant-tables`,
  `local-infile`, `secure-file-priv`
- **Dangerous features**, **logging & forensics**
- **Replication / Galera**, **file permissions**, **hardening**, **hygiene**
- **Host-level** checks — `~/.my.cnf`, `.mylogin.cnf`, shell history
- **Framework mapping** — CIS Benchmark + CWE + MITRE ATT&CK, A–F grade
- `--root`-aware discovery, `--flavor` (mysql / mariadb)
- **Exports** — TXT / Markdown / JSON / CSV / SARIF, `--fail-on` CI gate
- **Hardened template** (`--template`), rule catalogue (`--list-rules` / `--explain`)
- **Self-test** (`--demo`) with an insecure sample configuration
- Interactive menu-driven TUI and a full non-interactive CLI

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: nothing else needed
- From source: Python 3.8+, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OMySqlX.git
cd OMySqlX
pip install .          # installs the `OMySqlX` command
# or: python3 -m omysqlx
```

## 🚀 Usage

```bash
OMySqlX                                          # interactive menu
OMySqlX --demo                                   # insecure sample config
OMySqlX --conf /etc/mysql/my.cnf                 # audit an option file
OMySqlX --root ./rootfs --scan                   # audit an extracted tree
OMySqlX --conf my.cnf --flavor mariadb --format sarif -o out.sarif --fail-on high
OMySqlX --template | --explain MYX-001 | --list-rules | --version
```

## 🗂️ Project layout

A Python package (`omysqlx/`): `identity_constants`, `colour_design_system`,
`banner`, `ui_primitives`, `config`, `finding_model`, `rule_catalogue`,
`knowledge_base`, `path_helpers`, `option_model` (parser + derived state), the
check modules (`checks_network_tls`, `checks_auth`, `checks_dangerous`,
`checks_logging_repl`, `checks_perms_hardening`, `host_level_checks`),
`discovery`, `scoring`, `rendering`, `exports`, `save_clipboard`,
`demo_selftest`, `interactive_modules`, `main_menu`, `cli_non_interactive_mode`
and `entry_point`.

## 📦 Part of OwlSec Toolkit

275+ original security and privacy tools — [owlsec.org](https://owlsec.org).

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU GPL-3.0](LICENSE).
