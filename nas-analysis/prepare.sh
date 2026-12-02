#!/bin/sh
# Explicit operator-run migration. Does not start or restart any containers.
set -eu
base=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$base/../nas-mysql"
umask 077
mkdir -p secrets
for key in mysql_analysis_password mysql_query_password query_token; do
 if [ ! -e "secrets/$key.txt" ]; then openssl rand -hex 32 > "secrets/$key.txt"; fi
 [ -s "secrets/$key.txt" ] || { echo "Empty secret: $key" >&2; exit 1; }
done
uid=${ANALYSIS_UID:-1000}
case "$uid" in ''|*[!0-9]*) echo 'Invalid ANALYSIS_UID' >&2; exit 1;; esac
gid=${ANALYSIS_GID:-1000}
case "$gid" in ''|*[!0-9]*) echo 'Invalid ANALYSIS_GID' >&2; exit 1;; esac
mkdir -p "${QUERY_AUTH_DIR:-./query-auth}"
chown "$uid:$gid" "${QUERY_AUTH_DIR:-./query-auth}"
chmod 700 "${QUERY_AUTH_DIR:-./query-auth}"
for name in mysql_analysis_password mysql_query_password query_token; do
 chgrp "$gid" "secrets/$name.txt"
 chmod 640 "secrets/$name.txt"
done
chgrp "$gid" secrets/tls/ca.crt
chmod 640 secrets/tls/ca.crt
analysis=$(cat secrets/mysql_analysis_password.txt)
query=$(cat secrets/mysql_query_password.txt)
# Hex-only values are safe SQL literals; never print secrets.
case "$analysis$query" in *[!a-f0-9]*) echo 'DB passwords must be generated hexadecimal values' >&2; exit 1;; esac
[ "${#analysis}" -ge 64 ] && [ "${#query}" -ge 64 ]
{
 cat "$base/schema.sql"
 printf "CREATE USER IF NOT EXISTS 'fsd_analysis'@'localhost' IDENTIFIED BY '%s';\n" "$analysis"
 printf "CREATE USER IF NOT EXISTS 'fsd_query'@'localhost' IDENTIFIED BY '%s';\n" "$query"
 # TCP 127.0.0.1 resolves localhost in current MySQL config. Create matching host explicitly too.
 for host in localhost 127.0.0.1; do
  printf "CREATE USER IF NOT EXISTS 'fsd_analysis'@'%s' IDENTIFIED BY '%s';\n" "$host" "$analysis"
  printf "CREATE USER IF NOT EXISTS 'fsd_query'@'%s' IDENTIFIED BY '%s';\n" "$host" "$query"
  printf "REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'fsd_analysis'@'%s';\n" "$host"
  printf "REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'fsd_query'@'%s';\n" "$host"
  for table in fsd_traffic_records fsd_capture_files fsd_analysis_status fsd_capture_sets; do
   printf "GRANT SELECT,INSERT,UPDATE ON fsd_logs.%s TO 'fsd_analysis'@'%s';\n" "$table" "$host"
  done
  for table in fsd_traffic_records fsd_capture_files fsd_analysis_status fsd_request_events fsd_event_details fsd_capture_sets; do
   printf "GRANT SELECT ON fsd_logs.%s TO 'fsd_query'@'%s';\n" "$table" "$host"
  done
  printf "ALTER USER 'fsd_analysis'@'%s' REQUIRE SSL;\nALTER USER 'fsd_query'@'%s' REQUIRE SSL;\n" "$host" "$host"
 done
 printf "GRANT INSERT ON fsd_logs.fsd_event_details TO 'fsd_ingest'@'%%';\n"
} | docker compose exec -T mysql sh -c 'MYSQL_PWD="$(cat /run/secrets/mysql_root_password)" exec mysql --protocol=socket -uroot fsd_logs'
echo 'Schema and least-privilege accounts prepared; no services restarted.'
echo 'Set PCAP_DIR, KEYLOG_DIR, ANALYSIS_STATE_DIR and filesystem permissions before starting analysis.'
