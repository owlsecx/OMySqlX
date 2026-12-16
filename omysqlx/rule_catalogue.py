from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .finding_model import _SEV_PENALTY

# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE  (CIS + CWE + MITRE ATT&CK mapping)
# ═══════════════════════════════════════════════════════════════


def _rule(rid: str, cat: str, sev: str, title: str, cis: str, cwe: str, mitre: str,
          desc: str, fix: str) -> Tuple[str, Dict[str, str]]:
    return rid, {"id": rid, "category": cat, "severity": sev, "title": title, "cis": cis,
                 "cwe": cwe, "mitre": mitre, "description": desc, "remediation": fix}

RULES: Dict[str, Dict[str, str]] = dict([
    # ── network ───────────────────────────────────────────────
    _rule("MYX-001", "network", "high", "bind-address on wildcard (0.0.0.0 / * / ::)",
          "CIS MySQL 1.x/4.x (limit network exposure)", "CWE-1327", "T1190",
          "mysqld is explicitly bound to every IPv4/IPv6 interface and is reachable from any "
          "network the host is attached to, exposing the authentication handshake to brute force "
          "and pre-auth vulnerabilities.",
          "Set `bind-address = 127.0.0.1` (or the single private interface the application uses) "
          "and firewall TCP/3306."),
    _rule("MYX-002", "network", "critical", "Public bind without any TLS — cleartext SQL on the network",
          "CIS MySQL 8.1 (require secure transport)", "CWE-319", "T1040",
          "The server listens on a public/wildcard address while no TLS material is configured "
          "and secure transport is not required: credentials (native auth scramble), queries "
          "and result sets cross the network in clear text.",
          "Configure ssl_cert/ssl_key/ssl_ca, set `require_secure_transport = ON`, and restrict "
          "bind-address."),
    _rule("MYX-003", "network", "medium", "No bind-address — default listens on all interfaces",
          "CIS MySQL 1.x (limit network exposure)", "CWE-1188", "T1190",
          "Without bind-address MySQL 8 and MariaDB listen on every interface (`*`). Exposure "
          "then depends solely on the host firewall.",
          "Add `bind-address = 127.0.0.1` under [mysqld], or `skip-networking` for socket-only use."),
    _rule("MYX-004", "network", "medium", "TCP networking enabled on a public interface (no skip-networking)",
          "CIS MySQL 1.x (limit network exposure)", "CWE-1327", "T1190",
          "`skip-networking` is absent while the server binds a non-loopback address. If every "
          "client is local (web stack on the same host), TCP is pure attack surface.",
          "For local-only deployments add `skip-networking` and connect via the UNIX socket."),
    _rule("MYX-005", "network", "medium", "X Protocol (mysqlx) listening on wildcard",
          "CIS MySQL 1.x (limit network exposure)", "CWE-1327", "T1190",
          "The X Plugin (port 33060) is enabled and bound to all interfaces, a second network "
          "listener that is often forgotten by firewall rules.",
          "Set `mysqlx = OFF` or `mysqlx_bind_address = 127.0.0.1`."),
    _rule("MYX-006", "network", "medium", "Administrative interface (admin_address) on non-loopback",
          "CIS MySQL 1.x (limit network exposure)", "CWE-1327", "T1078",
          "The dedicated admin connection interface accepts CONNECTION_ADMIN logins and ignores "
          "max_connections; binding it publicly exposes privileged access paths.",
          "Bind admin_address to 127.0.0.1 or a management VLAN only."),
    _rule("MYX-007", "network", "low", "skip-name-resolve not set (DNS-based grants / slow auth)",
          "CIS MySQL 4.x (skip_name_resolve)", "CWE-350", "T1557",
          "Without skip-name-resolve, host-name based grants can be satisfied by attacker "
          "controlled reverse DNS, and DNS outages slow or block logins.",
          "Add `skip-name-resolve` and use IP-based account hosts."),
    _rule("MYX-008", "network", "low", "Non-default but well-known port offers no protection",
          "", "CWE-1327", "T1046",
          "The port was changed from 3306 while the server is still publicly bound; port "
          "obscurity does not reduce exposure.",
          "Rely on bind-address, firewalling and TLS rather than port changes."),
    _rule("MYX-009", "network", "low", "max_connect_errors very high — brute-force throttling disabled",
          "", "CWE-307", "T1110",
          "A very large max_connect_errors effectively disables host blocking after failed "
          "handshakes.",
          "Keep max_connect_errors at a modest value (e.g. 100) and use connection_control."),
    _rule("MYX-010", "network", "info", "Networking disabled (skip-networking) — socket only",
          "CIS MySQL 1.x", "", "",
          "The server accepts only UNIX socket / named pipe connections.", "—"),
    # ── tls ───────────────────────────────────────────────────
    _rule("MYX-020", "tls", "high", "TLS not configured (no ssl_cert / ssl_key) on a networked server",
          "CIS MySQL 8.1 (have_ssl / TLS enabled)", "CWE-319", "T1040",
          "No certificate and key are configured. Unless auto-generated certificates exist in "
          "the datadir (MySQL 8 auto_generate_certs) TCP clients connect in clear text; "
          "MariaDB < 11.4 never auto-generates.",
          "Provision a CA-signed certificate: ssl_ca, ssl_cert, ssl_key under [mysqld]."),
    _rule("MYX-021", "tls", "medium", "require_secure_transport is OFF — clients may connect without TLS",
          "CIS MySQL 8.1 (require_secure_transport)", "CWE-319", "T1040",
          "TLS is optional, so any client (or a downgrade attacker) can use an unencrypted "
          "session.",
          "Set `require_secure_transport = ON` (and REQUIRE SSL/X509 on remote accounts)."),
    _rule("MYX-022", "tls", "high", "TLS explicitly disabled (skip-ssl / ssl = 0 / have_ssl = DISABLED)",
          "CIS MySQL 8.1 (have_ssl)", "CWE-319", "T1040",
          "SSL/TLS support was switched off in the option file; every TCP session is plaintext.",
          "Remove `skip-ssl` / `ssl=0` and configure certificates."),
    _rule("MYX-023", "tls", "medium", "Legacy TLS protocol versions enabled (TLSv1 / TLSv1.1 / SSLv3)",
          "CIS MySQL 8.x (tls_version)", "CWE-327", "T1557",
          "tls_version allows deprecated protocols vulnerable to downgrade and BEAST/POODLE-class "
          "attacks.",
          "Set `tls_version = TLSv1.2,TLSv1.3`."),
    _rule("MYX-024", "tls", "medium", "Weak TLS cipher list (NULL / EXPORT / RC4 / DES / MD5 / aNULL)",
          "CIS MySQL 8.x (ssl_cipher)", "CWE-327", "T1557",
          "ssl_cipher includes broken or anonymous cipher suites.",
          "Use a modern AEAD list, e.g. `ssl_cipher = ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384`."),
    _rule("MYX-025", "tls", "low", "No ssl_ca — client certificates cannot be verified",
          "CIS MySQL 8.2 (REQUIRE X509 for remote users)", "CWE-295", "T1557",
          "Without a CA the server cannot enforce REQUIRE X509 / ISSUER on accounts.",
          "Configure ssl_ca and use certificate-bound accounts for privileged users."),
    _rule("MYX-026", "tls", "medium", "Configured TLS file does not exist",
          "", "CWE-1188", "",
          "An ssl_* path points to a missing file; mysqld will fail TLS initialisation and, "
          "depending on version, silently run without TLS.",
          "Fix the path or deploy the certificate material."),
    _rule("MYX-027", "tls", "low", "Client option group disables TLS (ssl-mode=DISABLED / skip-ssl)",
          "CIS MySQL 8.x", "CWE-319", "T1040",
          "A client group forces unencrypted connections for CLI tools and scripts.",
          "Use `ssl-mode = VERIFY_IDENTITY` (MySQL) or `ssl-verify-server-cert` (MariaDB)."),
    _rule("MYX-028", "tls", "info", "TLS configured and enforced",
          "CIS MySQL 8.1", "", "", "Certificate material is configured and secure transport is required.", "—"),
    # ── auth ──────────────────────────────────────────────────
    _rule("MYX-040", "auth", "medium", "Default authentication plugin is mysql_native_password (SHA-1)",
          "CIS MySQL 7.1 (default_authentication_plugin)", "CWE-916", "T1110.002",
          "mysql_native_password stores double-SHA1 hashes that are cheap to crack offline and "
          "replayable from captured scrambles; it is deprecated in MySQL 8.0 and removed in 9.0.",
          "Use `authentication_policy = caching_sha2_password` (MySQL 8.0.27+) or ed25519 / "
          "unix_socket on MariaDB."),
    _rule("MYX-041", "auth", "high", "old_passwords enabled — pre-4.1 password hashing",
          "CIS MySQL 7.x", "CWE-328", "T1110.002",
          "old_passwords=1 generates the broken pre-4.1 16-byte hash format, trivially reversible.",
          "Remove old_passwords (set 0) and reset affected account passwords."),
    _rule("MYX-042", "auth", "high", "secure_auth disabled — legacy hash logins accepted",
          "CIS MySQL 7.x (secure_auth)", "CWE-328", "T1110",
          "secure_auth=OFF lets accounts with pre-4.1 hashes authenticate.",
          "Set `secure_auth = ON` (default) and upgrade legacy hashes."),
    _rule("MYX-043", "auth", "medium", "No password-strength plugin loaded",
          "CIS MySQL 7.6 (password complexity)", "CWE-521", "T1110",
          "Neither validate_password (MySQL) nor simple_password_check / cracklib_password_check "
          "(MariaDB) is loaded, so CREATE USER / ALTER USER accept trivial passwords.",
          "MySQL: `plugin-load-add = validate_password.so` (or the component); MariaDB: "
          "`plugin_load_add = simple_password_check`."),
    _rule("MYX-044", "auth", "low", "Password-strength policy is weak",
          "CIS MySQL 7.6 (password complexity)", "CWE-521", "T1110",
          "The password validation policy is LOW or the minimum length is short.",
          "validate_password.policy = MEDIUM/STRONG and length ≥ 14."),
    _rule("MYX-045", "auth", "critical", "skip-grant-tables — authentication completely disabled",
          "CIS MySQL 4.5 (skip-grant-tables)", "CWE-306", "T1078",
          "The privilege system is bypassed: anyone who can connect is effectively root.",
          "Remove `skip-grant-tables` immediately and restart; audit for unauthorised changes."),
    _rule("MYX-046", "auth", "high", "Plaintext password stored in option file",
          "CIS MySQL 7.2 (no passwords in global config)", "CWE-256", "T1552.001",
          "A `password` / `master-password` / `wsrep_sst_auth` value is written in clear text in "
          "an option file readable by services and backups.",
          "Use mysql_config_editor (.mylogin.cnf), unix_socket/auth_socket, or a secrets manager; "
          "restrict file mode to 0600."),
    _rule("MYX-047", "auth", "high", "Weak / default password in option file",
          "CIS MySQL 7.6", "CWE-521", "T1110.001",
          "The stored password is short, common, or matches a known default.",
          "Rotate to a long random secret and remove it from the option file."),
    _rule("MYX-048", "auth", "low", "default_password_lifetime not set or 0 (never expires)",
          "CIS MySQL 7.4 (password expiry)", "CWE-262", "T1078",
          "Passwords never expire unless set per account.",
          "Set `default_password_lifetime = 365` (or your policy value)."),
    _rule("MYX-049", "auth", "low", "No failed-login throttling (connection_control / max_password_errors)",
          "CIS MySQL 7.x (lockout)", "CWE-307", "T1110",
          "Online brute force is not slowed: connection_control (MySQL) and max_password_errors "
          "(MariaDB) are unset.",
          "MySQL: load connection_control plugin; MariaDB: `max_password_errors = 10`."),
    _rule("MYX-050", "auth", "medium", "Empty password configured for a client group",
          "CIS MySQL 7.x", "CWE-258", "T1078",
          "`password =` with an empty value suggests password-less accounts are in use.",
          "Use unix_socket authentication or set a strong password."),
    _rule("MYX-051", "auth", "info", "Socket-peer authentication available (unix_socket / auth_socket)",
          "", "", "", "OS-identity based authentication is configured for local administration.", "—"),
    # ── features ──────────────────────────────────────────────
    _rule("MYX-060", "features", "high", "local_infile enabled — LOAD DATA LOCAL file exfiltration",
          "CIS MySQL 4.4 (local_infile = 0)", "CWE-73", "T1005",
          "With local_infile ON a malicious or compromised server/proxy can request arbitrary "
          "client files, and SQL injection can read files via LOAD DATA LOCAL.",
          "Set `local_infile = 0` under [mysqld] (and [client])."),
    _rule("MYX-061", "features", "medium", "symbolic-links enabled",
          "CIS MySQL 4.6 (skip-symbolic-links)", "CWE-59", "T1222",
          "Symlinked tables let a user with FILE/ALTER privilege point table files outside the "
          "datadir, overwriting or reading arbitrary files as the mysql user.",
          "Set `skip-symbolic-links` (or `symbolic-links = 0`)."),
    _rule("MYX-062", "features", "high", "secure_file_priv empty — FILE privilege reaches the whole filesystem",
          "CIS MySQL 4.8 (secure_file_priv)", "CWE-552", "T1005",
          "An empty secure_file_priv disables the import/export directory restriction: "
          "SELECT … INTO OUTFILE and LOAD_FILE() work anywhere the mysql user can read/write "
          "(webshell drop, /etc reads).",
          "Set `secure_file_priv = /var/lib/mysql-files` (dedicated, 0750) or NULL to disable."),
    _rule("MYX-063", "features", "low", "secure_file_priv not set explicitly",
          "CIS MySQL 4.8 (secure_file_priv)", "CWE-1188", "T1005",
          "The value depends on the compiled default, which is empty on many source/MariaDB "
          "builds.",
          "Set secure_file_priv explicitly to a dedicated directory."),
    _rule("MYX-064", "features", "medium", "secure_file_priv points to a shared / world-writable location",
          "CIS MySQL 4.8", "CWE-552", "T1105",
          "The import/export directory is /tmp, a web root or another shared path, letting other "
          "users plant or collect files.",
          "Use a dedicated directory owned by mysql with mode 0750."),
    _rule("MYX-065", "features", "high", "allow-suspicious-udfs enabled",
          "CIS MySQL 4.x", "CWE-829", "T1059",
          "User-defined functions without the xxx_init symbol can be loaded, easing native code "
          "execution through CREATE FUNCTION … SONAME.",
          "Remove `allow-suspicious-udfs`."),
    _rule("MYX-066", "features", "medium", "plugin_dir in a shared / writable location",
          "CIS MySQL 4.x", "CWE-427", "T1574",
          "A plugin directory under /tmp or a world-writable path lets local users plant shared "
          "objects that load as the mysql user.",
          "Keep plugin_dir at the packaged default, owned by root, mode 0755."),
    _rule("MYX-067", "features", "low", "local_infile not disabled (MariaDB / pre-8.0 default is ON)",
          "CIS MySQL 4.4 (local_infile = 0)", "CWE-1188", "T1005",
          "local_infile is absent and this flavour/version enables it by default.",
          "Set `local_infile = 0` explicitly."),
    _rule("MYX-068", "features", "low", "symbolic-links not disabled (MariaDB / 5.7 default is ON)",
          "CIS MySQL 4.6", "CWE-1188", "T1222",
          "symbolic-links is not set and the default for this flavour allows symlinked tables.",
          "Add `skip-symbolic-links`."),
    _rule("MYX-069", "features", "low", "sql_mode lacks STRICT_ALL_TABLES / STRICT_TRANS_TABLES",
          "CIS MySQL 4.9 (STRICT_ALL_TABLES)", "CWE-20", "",
          "Non-strict mode silently truncates or coerces invalid data, enabling integrity "
          "bypasses (e.g. truncated unique usernames).",
          "Include `STRICT_ALL_TABLES` (or STRICT_TRANS_TABLES) in sql_mode."),
    _rule("MYX-070", "features", "low", "client group enables local-infile",
          "CIS MySQL 4.4", "CWE-73", "T1005",
          "A client option group turns on local-infile, so CLI tools answer LOAD DATA LOCAL "
          "requests from any server they connect to.",
          "Remove local-infile from client groups."),
    _rule("MYX-071", "features", "low", "skip-show-database not set",
          "", "CWE-200", "T1087",
          "Every account can enumerate database names it has any privilege on.",
          "Consider `skip-show-database` on multi-tenant servers."),
    _rule("MYX-072", "features", "medium", "mysqld_safe malloc-lib / ledir override (CVE-2016-6662 class)",
          "", "CWE-427", "T1574.006",
          "The [mysqld_safe] group sets malloc-lib / ledir / mysqld path; if the option file is "
          "writable by the mysql user this becomes root code execution.",
          "Remove the override or ensure the option file is root-owned and not writable by mysql."),
    # ── logging ───────────────────────────────────────────────
    _rule("MYX-080", "logging", "medium", "Binary log disabled — no forensic / PITR trail",
          "CIS MySQL 6.x (log_bin)", "CWE-778", "T1070",
          "Without the binary log there is no record of data-changing statements for incident "
          "response or point-in-time recovery.",
          "Enable `log_bin = /var/log/mysql/mysql-bin` with `server_id` and a retention policy "
          "(binlog_expire_logs_seconds / expire_logs_days)."),
    _rule("MYX-081", "logging", "high", "general_log enabled — every query (incl. secrets) logged",
          "CIS MySQL 6.x (general log)", "CWE-532", "T1552",
          "The general query log records every statement verbatim, including literals from "
          "INSERTs of tokens, PII, and on some versions IDENTIFIED BY passwords.",
          "Disable general_log in production; use an audit plugin with filtering instead."),
    _rule("MYX-082", "logging", "high", "log-raw enabled — passwords written to logs unrewritten",
          "CIS MySQL 6.5 (log-raw = OFF)", "CWE-532", "T1552",
          "log-raw disables password rewriting, so CREATE USER / ALTER USER passwords appear in "
          "clear text in general and slow logs.",
          "Set `log-raw = OFF`."),
    _rule("MYX-083", "logging", "medium", "Log file in a shared / world-readable location",
          "CIS MySQL 3.x / 6.2", "CWE-532", "T1005",
          "A general / slow / error log path is under /tmp, a web root or similar shared "
          "location.",
          "Store logs under /var/log/mysql (0750, owner mysql)."),
    _rule("MYX-084", "logging", "low", "log_error not set",
          "CIS MySQL 6.1 (log_error)", "CWE-778", "",
          "Without an explicit error log, messages may be lost or go to stderr/journal only.",
          "Set `log_error = /var/log/mysql/error.log`."),
    _rule("MYX-085", "logging", "low", "Error log verbosity too low",
          "CIS MySQL 6.3 (log_error_verbosity = 2)", "CWE-778", "",
          "log_error_verbosity / log_warnings below 2 suppresses aborted connection and "
          "access-denied warnings useful for detecting brute force.",
          "Set `log_error_verbosity = 3` (MySQL) or `log_warnings = 2` (MariaDB)."),
    _rule("MYX-086", "logging", "low", "Binary logs not encrypted at rest",
          "CIS MySQL 6.x (binlog encryption)", "CWE-311", "T1005",
          "log_bin is on but binlog_encryption (MySQL) / encrypt_binlog (MariaDB) is off; "
          "binlogs contain every row change.",
          "Enable binlog encryption with a keyring / file_key_management plugin."),
    _rule("MYX-087", "logging", "low", "No audit plugin configured",
          "CIS MySQL 6.x (audit logging)", "CWE-778", "T1562.002",
          "Neither audit_log (MySQL Enterprise), server_audit (MariaDB) nor a third-party audit "
          "plugin is loaded, so logins and DDL are not recorded.",
          "MariaDB: `plugin_load_add = server_audit` + `server_audit_logging = ON`."),
    _rule("MYX-088", "logging", "low", "sync_binlog != 1 — binlog may lose committed events",
          "CIS MySQL 6.x", "CWE-778", "",
          "With sync_binlog 0 a crash can lose events, weakening forensic integrity.",
          "Set `sync_binlog = 1`."),
    _rule("MYX-089", "logging", "info", "Binary log enabled",
          "", "", "", "The binary log is enabled.", "—"),
    _rule("MYX-090", "logging", "medium", "Slow query log with log_queries_not_using_indexes in shared path",
          "", "CWE-532", "T1005",
          "Slow log captures full statements and is stored in a shared location.",
          "Move slow_query_log_file to /var/log/mysql."),
    # ── replication ───────────────────────────────────────────
    _rule("MYX-100", "replication", "high", "Replication configured without SSL",
          "CIS MySQL 9.2 (replication SSL)", "CWE-319", "T1040",
          "Replica options are present but no master-ssl / source SSL material is configured; "
          "the replication user's credentials and the entire binlog stream travel in clear.",
          "Use CHANGE REPLICATION SOURCE … SOURCE_SSL=1, SOURCE_SSL_VERIFY_SERVER_CERT=1 (or "
          "master-ssl options on MariaDB)."),
    _rule("MYX-101", "replication", "high", "Replication password stored in option file",
          "CIS MySQL 9.x", "CWE-256", "T1552.001",
          "master-password (deprecated/removed option) stores the replication secret in clear.",
          "Remove it; store credentials in mysql.slave_master_info via CHANGE MASTER."),
    _rule("MYX-102", "replication", "high", "Galera / wsrep traffic not encrypted",
          "CIS MariaDB (Galera SSL)", "CWE-319", "T1040",
          "wsrep is enabled but wsrep_provider_options lacks socket.ssl* and wsrep_ssl_mode is "
          "unset: write-set replication and IST run in clear text.",
          "Set `wsrep_provider_options = \"socket.ssl_key=…;socket.ssl_cert=…;socket.ssl_ca=…\"` "
          "or `wsrep_ssl_mode = SERVER_X509`."),
    _rule("MYX-103", "replication", "medium", "Galera SST credentials in clear (wsrep_sst_auth)",
          "CIS MariaDB (Galera)", "CWE-256", "T1552.001",
          "wsrep_sst_auth holds user:password for state snapshot transfer.",
          "Use the mariabackup SST with unix_socket auth or restrict file mode to 0600."),
    _rule("MYX-104", "replication", "medium", "Replication metadata repository is FILE",
          "CIS MySQL 9.3 (master_info_repository = TABLE)", "CWE-256", "T1552.001",
          "master.info / relay-log.info files store the replication password in plain text in "
          "the datadir.",
          "Set master_info_repository = TABLE and relay_log_info_repository = TABLE "
          "(defaults in 8.0)."),
    _rule("MYX-105", "replication", "low", "Replica not read_only",
          "", "CWE-284", "T1565.001",
          "A server configured as a replica accepts writes, risking divergence and unaudited "
          "changes.",
          "Set `read_only = ON` and `super_read_only = ON` on replicas."),
    _rule("MYX-106", "replication", "low", "binlog_format = STATEMENT",
          "", "CWE-1188", "",
          "Statement-based logging replays non-deterministic statements and offers poorer "
          "forensics than ROW.",
          "Use `binlog_format = ROW`."),
    _rule("MYX-107", "replication", "medium", "Galera SST method rsync without encryption",
          "CIS MariaDB (Galera)", "CWE-319", "T1040",
          "wsrep_sst_method=rsync copies the whole datadir unencrypted.",
          "Use mariabackup SST with [sst] encrypt/ssl options."),
    # ── perms ─────────────────────────────────────────────────
    _rule("MYX-120", "perms", "critical", "Option file world-writable",
          "CIS MySQL 3.x (option file permissions)", "CWE-732", "T1574",
          "Any local user can inject options (e.g. plugin-load, init-file, malloc-lib) that run "
          "as mysql or root on next restart.",
          "chmod 0644 (0640 if it holds secrets), owner root."),
    _rule("MYX-121", "perms", "high", "Option file with password is world-readable",
          "CIS MySQL 7.2", "CWE-732", "T1552.001",
          "Credentials in the file can be read by every local user.",
          "chmod 0600 and chown to the owning account."),
    _rule("MYX-122", "perms", "high", "datadir accessible by other users",
          "CIS MySQL 3.1 (datadir permissions)", "CWE-732", "T1005",
          "Table files, binlogs and possibly master.info are readable (or writable) by "
          "non-mysql users.",
          "chmod 0750 (or 0700) the datadir, owner mysql:mysql."),
    _rule("MYX-123", "perms", "high", "User ~/.my.cnf with password readable by group/others",
          "CIS MySQL 7.2", "CWE-732", "T1552.001",
          "A per-user client option file containing a password is group- or world-readable.",
          "chmod 0600 ~/.my.cnf (or switch to mysql_config_editor / unix_socket)."),
    _rule("MYX-124", "perms", "high", "TLS private key readable by other users",
          "CIS MySQL 3.7 (SSL key permissions)", "CWE-732", "T1552.004",
          "The server private key can be read by local users, enabling impersonation and "
          "decryption.",
          "chmod 0400 and chown mysql."),
    _rule("MYX-125", "perms", "medium", "Log file world-readable",
          "CIS MySQL 3.3 / 3.6", "CWE-532", "T1005",
          "General / slow / error / binary log can be read by any local user.",
          "chmod 0640, owner mysql:adm or mysql:mysql."),
    _rule("MYX-126", "perms", "medium", "Option file group-writable",
          "CIS MySQL 3.x", "CWE-732", "T1574",
          "Members of the owning group can inject server options.",
          "chmod g-w."),
    _rule("MYX-127", "perms", "low", ".mylogin.cnf / .mysql_history readable by others",
          "CIS MySQL 2.x (history files)", "CWE-532", "T1552.003",
          "Obfuscated login paths or the client history (which may contain passwords from "
          "typed statements) are readable by others.",
          "chmod 0600; set MYSQL_HISTFILE=/dev/null for privileged users."),
    _rule("MYX-128", "perms", "info", "datadir not present on this filesystem",
          "", "", "", "The configured datadir could not be found (offline image or remote host).", "—"),
    # ── hardening ─────────────────────────────────────────────
    _rule("MYX-140", "hardening", "high", "mysqld runs as root (user = root)",
          "CIS MySQL 1.x (dedicated least-privileged account)", "CWE-250", "T1068",
          "Running the server as root turns any FILE / UDF / plugin abuse into full host "
          "compromise.",
          "Set `user = mysql` and fix ownership of datadir and logs."),
    _rule("MYX-141", "hardening", "low", "max_user_connections unlimited",
          "", "CWE-770", "T1499",
          "A single account can exhaust max_connections.",
          "Set max_user_connections or per-account MAX_USER_CONNECTIONS."),
    _rule("MYX-142", "hardening", "medium", "init_file / init_connect points to a writable location",
          "", "CWE-427", "T1546",
          "SQL executed at start-up or on every connection is read from a path other users may "
          "modify.",
          "Keep init files root-owned, mode 0600, outside shared directories."),
    _rule("MYX-143", "hardening", "low", "Data-at-rest encryption not configured",
          "CIS MySQL 4.x (encryption)", "CWE-311", "T1005",
          "No keyring / file_key_management and no default table encryption: stolen disks or "
          "backups expose data.",
          "Configure a keyring component and default_table_encryption / innodb_encrypt_tables."),
    _rule("MYX-144", "hardening", "medium", "Dangerous plugin loaded",
          "", "CWE-829", "T1059",
          "A plugin with code-execution or bypass potential (e.g. ha_connect with file/ODBC "
          "access, auth_test_plugin, qa_auth_*) is loaded.",
          "Remove the plugin unless strictly required."),
    _rule("MYX-145", "hardening", "low", "performance_schema disabled",
          "", "CWE-778", "",
          "performance_schema provides connection and statement telemetry used for detection.",
          "Leave performance_schema = ON."),
    _rule("MYX-146", "hardening", "medium", "Deprecated / removed security option still present",
          "", "CWE-1104", "",
          "An option removed in current versions is present; the server may refuse to start "
          "or the intended control silently does nothing.",
          "Replace with the modern equivalent."),
    # ── parser / hygiene ──────────────────────────────────────
    _rule("MYX-160", "parser", "low", "Possible misspelled option",
          "", "CWE-1188", "",
          "The option is unknown but closely resembles a known security option; mysqld will "
          "refuse to start or (with loose-) silently ignore it.",
          "Correct the spelling."),
    _rule("MYX-161", "parser", "info", "Option overridden later (last value wins)",
          "", "", "", "The same server option is set more than once with different values.",
          "Keep one authoritative definition."),
    _rule("MYX-162", "parser", "low", "!include / !includedir target missing",
          "", "CWE-1188", "",
          "An include directive references a file or directory that does not exist.",
          "Fix or remove the include."),
    _rule("MYX-163", "parser", "low", "Unparseable line",
          "", "", "", "The line is not a valid option, group header or directive.", "Fix syntax."),
    _rule("MYX-164", "parser", "low", "Option outside any [group]",
          "", "", "", "Options before the first group header are an error for mysqld.",
          "Move it under [mysqld] or the intended group."),
    _rule("MYX-165", "parser", "info", "Audit summary", "", "", "", "Parse statistics.", "—"),
    _rule("MYX-166", "parser", "info", "Internal check error", "", "", "", "A check raised an exception.", "—"),
    _rule("MYX-167", "parser", "info", "No server group found",
          "", "", "", "The file only contains client groups; server rules were skipped.", "—"),
    _rule("MYX-168", "parser", "low", "Include depth / loop limit reached",
          "", "", "", "Include recursion stopped at the configured max_depth.", "Flatten includes."),
])

def finding(rule_id: str, detail: str = "", evidence: str = "", file: str = "",
            line: int = 0, severity: Optional[str] = None, title: Optional[str] = None
            ) -> Dict[str, Any]:
    r = RULES.get(rule_id, {"category": "parser", "severity": "info", "title": rule_id,
                            "cis": "", "cwe": "", "mitre": "", "remediation": "",
                            "description": ""})
    sev = severity or r["severity"]
    if sev not in _SEV_PENALTY:
        sev = "info"
    return {
        "rule": rule_id, "category": r["category"], "severity": sev,
        "title": title or r["title"], "detail": detail or r["description"],
        "fix": r["remediation"], "cis": r["cis"], "cwe": r["cwe"], "mitre": r["mitre"],
        "evidence": evidence, "file": file, "line": int(line or 0),
    }
