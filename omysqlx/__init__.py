# OMySqlX — Offline MySQL / MariaDB Configuration Auditor
# Audits MySQL / MariaDB server configuration off disk and read-only:
# an option-file parser mirroring my_load_defaults / mysys semantics
# (includes, groups, !includedir) builds a derived state, then checks
# network exposure (bind-address, skip-networking), TLS, authentication
# (plugins, skip-grant-tables, LOCAL INFILE), dangerous features,
# logging & forensics, replication / Galera, file permissions,
# hardening and hygiene, plus host-level files (~/.my.cnf,
# .mylogin.cnf, history). Maps findings to the CIS Benchmark, CWE and
# MITRE ATT&CK with a score, an A–F grade and TXT / MD / JSON / CSV /
# SARIF export. Standard library only.

__version__ = "1.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
