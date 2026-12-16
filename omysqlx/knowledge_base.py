from __future__ import annotations

from typing import Dict, Set, Tuple
import re

# ═══════════════════════════════════════════════════════════════
# KNOWLEDGE BASE
# ═══════════════════════════════════════════════════════════════


# Option groups read by the server daemon (mysqld / mariadbd).
_SERVER_GROUP_RE = re.compile(
    r"^(mysqld\d*|server|mariadb|mariadbd|galera|mysqld-\d+(\.\d+)*|mariadb-\d+(\.\d+)*|"
    r"mariadbd-\d+(\.\d+)*|server-\d+(\.\d+)*|embedded)$", re.I)
_SAFE_GROUP_RE = re.compile(r"^(mysqld_safe|mariadbd-safe|mariadb-safe|safe_mysqld|mysqld_multi)$", re.I)
_CLIENT_GROUP_RE = re.compile(
    r"^(client|client-server|client-mariadb|mariadb-client|mysql|mysqldump|mysqladmin|mysqlcheck|"
    r"mysqlimport|mysqlshow|mysqlslap|mysqlbinlog|mysql_upgrade|mariadb-dump|mariadb-admin|"
    r"mariadb-check|mariadb-import|mariadb-upgrade|mariadb-backup|mariabackup|xtrabackup|"
    r"mysqlpump|mysqlsh|sst|odbc|client-[\w.]+)$", re.I)

# Server options whose literal name starts with skip_ (NOT a negated boolean).
_LITERAL_SKIP: Set[str] = {
    "skip_networking", "skip_name_resolve", "skip_grant_tables", "skip_show_database",
    "skip_external_locking", "skip_slave_start", "skip_replica_start", "skip_host_cache",
    "skip_stack_trace", "skip_new", "skip_log_error", "skip_character_set_client_handshake",
    "skip_innodb", "skip_bdb", "skip_partition", "skip_symlink", "skip_locking",
    "skip_safemalloc", "skip_thread_priority", "skip_slave_errors", "skip_replica_errors",
    "skip_log_bin", "skip_ssl", "skip_symbolic_links", "skip_networking_",
}
# … of those, these ARE negations we canonicalise as well
_SKIP_NEGATES: Dict[str, str] = {
    "skip_log_bin": "log_bin", "skip_ssl": "ssl", "skip_symbolic_links": "symbolic_links",
    "skip_symlink": "symbolic_links",
}

_ALIASES: Dict[str, str] = {
    "bind_address": "bind_address", "bind": "bind_address",
    "have_symlink": "symbolic_links", "symlink": "symbolic_links",
    "local_infile": "local_infile", "enable_local_infile": "local_infile",
    "log": "general_log_file", "log_slow_queries": "slow_query_log_file",
    "master_info_repository": "master_info_repository",
    "source_info_repository": "master_info_repository",
    "relay_log_info_repository": "relay_log_info_repository",
    "skip_slave_start": "skip_replica_start",
    "log_bin_basename": "log_bin",
    "validate_password_policy": "validate_password.policy",
    "validate_password_length": "validate_password.length",
    "validate_password_policy_": "validate_password.policy",
    "ssl_key_file": "ssl_key", "ssl_cert_file": "ssl_cert", "ssl_ca_file": "ssl_ca",
}

# Known options (server + client) used for typo detection — security-relevant subset.
KNOWN_OPTIONS: Set[str] = set("""
bind_address port socket skip_networking skip_name_resolve skip_grant_tables skip_show_database
mysqlx mysqlx_bind_address mysqlx_port admin_address admin_port create_admin_listener_thread
ssl ssl_ca ssl_capath ssl_cert ssl_key ssl_cipher ssl_crl ssl_crlpath tls_version tls_ciphersuites
require_secure_transport ssl_mode ssl_verify_server_cert ssl_fips_mode have_ssl auto_generate_certs
default_authentication_plugin authentication_policy old_passwords secure_auth plugin_load
plugin_load_add plugin_dir validate_password validate_password.policy validate_password.length
validate_password.mixed_case_count validate_password.number_count validate_password.special_char_count
simple_password_check simple_password_check_minimal_length cracklib_password_check
default_password_lifetime max_password_errors password_reuse_interval password_history
connection_control_failed_connections_threshold connection_control_min_connection_delay
local_infile symbolic_links secure_file_priv allow_suspicious_udfs sql_mode skip_external_locking
log_bin log_bin_index server_id general_log general_log_file log_raw log_error log_error_verbosity
log_warnings slow_query_log slow_query_log_file long_query_time log_queries_not_using_indexes
log_output binlog_format binlog_encryption encrypt_binlog sync_binlog expire_logs_days
binlog_expire_logs_seconds relay_log relay_log_index read_only super_read_only log_slave_updates
log_replica_updates master_host master_user master_password master_port master_ssl master_ssl_ca
master_ssl_cert master_ssl_key master_ssl_verify_server_cert master_connect_retry
master_info_repository relay_log_info_repository replicate_do_db replicate_ignore_db
replicate_do_table replicate_wild_do_table report_host gtid_mode enforce_gtid_consistency
wsrep_on wsrep_provider wsrep_provider_options wsrep_cluster_address wsrep_cluster_name
wsrep_node_address wsrep_sst_method wsrep_sst_auth wsrep_ssl_mode wsrep_node_name
user datadir basedir tmpdir pid_file innodb_data_home_dir innodb_log_group_home_dir
max_connections max_user_connections max_connect_errors wait_timeout interactive_timeout
init_file init_connect performance_schema event_scheduler character_set_server collation_server
default_table_encryption innodb_encrypt_tables innodb_encrypt_log early_plugin_load
keyring_file_data file_key_management_filename file_key_management server_audit_logging
server_audit_events server_audit_file_path audit_log audit_log_file audit_log_policy
password host database ledir malloc_lib mysqld log_timestamps lower_case_table_names
key_buffer_size max_allowed_packet thread_stack thread_cache_size innodb_buffer_pool_size
innodb_file_per_table innodb_flush_log_at_trx_commit query_cache_size query_cache_type
table_open_cache open_files_limit nice syslog timezone default_storage_engine
""".split())

_SECURITY_TYPO_TARGETS: Set[str] = {
    "bind_address", "skip_networking", "skip_name_resolve", "local_infile", "symbolic_links",
    "secure_file_priv", "require_secure_transport", "ssl_cert", "ssl_key", "ssl_ca",
    "tls_version", "general_log", "log_bin", "log_raw", "default_authentication_plugin",
    "validate_password", "skip_grant_tables", "allow_suspicious_udfs", "old_passwords",
    "secure_auth", "skip_symbolic_links", "sql_mode", "log_error", "master_ssl",
    "mysqlx_bind_address", "admin_address", "plugin_load_add",
}

_DEPRECATED: Dict[str, str] = {
    "master_host": "removed in 5.5 — use CHANGE REPLICATION SOURCE",
    "master_user": "removed in 5.5", "master_password": "removed in 5.5",
    "master_port": "removed in 5.5", "master_connect_retry": "removed in 5.5",
    "skip_locking": "removed — use skip_external_locking",
    "log_slow_queries": "removed — use slow_query_log_file",
    "log": "removed — use general_log / general_log_file",
    "secure_auth": "removed in MySQL 8.0 (always ON)",
    "old_passwords": "removed in MySQL 8.0",
    "default_authentication_plugin": "deprecated in 8.0.27, removed in 8.4 — use authentication_policy",
    "have_symlink": "read-only status variable, not an option",
    "have_ssl": "read-only status variable, not an option",
    "expire_logs_days": "deprecated in MySQL 8.0 — use binlog_expire_logs_seconds",
    "query_cache_size": "query cache removed in MySQL 8.0",
    "tx_isolation": "removed — use transaction_isolation",
}

_WILDCARD_BINDS: Set[str] = {"0.0.0.0", "*", "::", "[::]", "0:0:0:0:0:0:0:0"}
_LOOPBACK_RE = re.compile(r"^(127\.\d+\.\d+\.\d+|::1|localhost|\[::1\])$", re.I)
_PRIVATE_RE = re.compile(r"^(10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+"
                         r"|169\.254\.\d+\.\d+|f[cd][0-9a-f]{2}:.*|fe80:.*)$", re.I)

_SHARED_DIR_RE = re.compile(r"^(/tmp|/var/tmp|/dev/shm|/run/shm|/var/www|/srv/www|/srv/http|"
                            r"/usr/share/nginx/html|/opt/lampp/htdocs|/home/[^/]+/public_html|"
                            r"/var/lib/php)(/|$)", re.I)

_WEAK_TLS_RE = re.compile(r"\b(SSLv2|SSLv3|TLSv1(\.0)?|TLSv1\.1)\b(?!\.[23])", re.I)
_WEAK_CIPHER_RE = re.compile(r"(^|[:,\s])(?!!)[A-Z0-9-]*(NULL|EXPORT|EXP-|RC4|DES-CBC|DES|3DES|"
                             r"MD5|aNULL|eNULL|ADH|AECDH|PSK-NULL|IDEA|SEED)[A-Z0-9-]*", re.I)

_RISKY_PLUGINS: Dict[str, str] = {
    "ha_connect": "CONNECT engine — reads/writes arbitrary files, ODBC/JDBC, REST",
    "auth_test_plugin": "test auth plugin — accepts any password",
    "qa_auth_server": "QA auth plugin", "qa_auth_interface": "QA auth plugin",
    "dialog_examples": "example auth plugin", "auth_0x0100": "test auth plugin",
    "test_plugin_server": "test auth plugin",
    "ha_example": "example storage engine", "daemon_example": "example daemon plugin",
    "mypluglib": "example UDF", "libmysql_udf_sys": "lib_mysqludf_sys — sys_exec() RCE",
    "lib_mysqludf_sys": "lib_mysqludf_sys — sys_exec() RCE", "raptor_udf": "raptor UDF RCE",
}

_COMMON_PASSWORDS: Set[str] = set("""
mysql mariadb root toor password passw0rd p@ssw0rd p@ssword admin admin123 123456 12345678
123456789 1234567890 qwerty qwerty123 letmein changeme changeit secret secret123 test test123
guest master replica repl replication slave dbpass dbpassword database db123 mysql123 mysqlpass
root123 rootpass rootroot welcome welcome1 abc123 111111 000000 dragon monkey sunshine
iloveyou trustno1 pass pass123 password1 password123 hunter2 owlsec mypassword sst sstpass
backup backup123 xtrabackup mariabackup wordpress drupal joomla magento
""".split())

# Defaults that differ by flavour: (mysql8, mariadb)
_FLAVOR_DEFAULTS: Dict[str, Tuple[str, str]] = {
    "local_infile":   ("OFF", "ON"),
    "symbolic_links": ("OFF", "ON"),
    "log_bin":        ("ON", "OFF"),
    "bind_address":   ("*", "*"),
    "require_secure_transport": ("OFF", "OFF"),
}
