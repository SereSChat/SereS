#!/bin/sh
# Backs up the SereS database every BACKUP_DAYS days (default 7) into
# /backups and keeps the newest BACKUP_KEEP (default 4). The database holds
# everything: accounts, chats, profile pictures and attachments.
# With SERES_DATABASE_URL (mysql://user:password@host:port/database) set,
# SereS runs on MariaDB and the backup is a mariadb-dump (seres-mariadb-*.sql.gz)
# instead of a copy of the SQLite file.
#
#   backup.sh        keep running and back up when the last backup is due
#   backup.sh now    back up once right away
#
# Used by deploy/offsite-backup.sh, not meant to be called by hand:
#   backup.sh export      fresh copy plus the settings (tar on stdin), encrypted
#                         for OFFSITE_BACKUP_RECIPIENT, on stdout
#   backup.sh unpack      stdin: secret key line, then an encrypted copy; checks
#                         it, keeps the database ready, settings tar on stdout
#   backup.sh restore-db  puts the unpacked database in place
set -eu
umask 077

DB="${BACKUP_DB:-/data/users.db}"
DATABASE_URL="${SERES_DATABASE_URL:-}"
DIR="${BACKUP_DIR:-/backups}"
DAYS="${BACKUP_DAYS:-7}"
KEEP="${BACKUP_KEEP:-4}"

require_positive_int() {
  case "$2" in
    ''|*[!0-9]*)
      echo "$1 must be a positive integer (>= 1), got: $2" >&2
      exit 1
      ;;
  esac
  if [ "$2" -lt 1 ]; then
    echo "$1 must be a positive integer (>= 1), got: $2" >&2
    exit 1
  fi
}

require_positive_int BACKUP_DAYS "$DAYS"
require_positive_int BACKUP_KEEP "$KEEP"

CURRENT_TMP=""
SLEEP_PID=""
STOP=0
WORK=""
SIGNAL_EXIT=0

cleanup() {
  if [ -n "${WORK:-}" ]; then
    rm -rf "$WORK"
    WORK=""
  fi
  if [ -n "${CURRENT_TMP:-}" ]; then
    rm -f "$CURRENT_TMP" "${CURRENT_TMP}.gz"
    CURRENT_TMP=""
  fi
}

on_signal() {
  STOP=1
  if [ -n "${SLEEP_PID:-}" ]; then
    kill "$SLEEP_PID" 2>/dev/null || true
  fi
  cleanup
  exit "$SIGNAL_EXIT"
}

trap cleanup EXIT
trap on_signal INT TERM HUP

# Splits SERES_DATABASE_URL into user, pass, host, port and name.
parse_database_url() {
  rest="${DATABASE_URL#*://}"
  creds="${rest%%@*}"
  hostpart="${rest#*@}"
  user="${creds%%:*}"
  pass="${creds#*:}"
  hostport="${hostpart%%/*}"
  name="${hostpart#*/}"
  name="${name%%\?*}"
  host="${hostport%%:*}"
  port="${hostport#*:}"
  if [ "$port" = "$hostport" ]; then port=3306; fi
}

# Backup of the MariaDB database (consistent while SereS keeps running).
backup_mariadb() {
  parse_database_url
  stamp="$(date +%Y-%m-%d_%H%M)"
  CURRENT_TMP="$(mktemp "$DIR/.seres-mariadb-$stamp.XXXXXX")"
  # The password goes through the environment, never the command line.
  if ! MYSQL_PWD="$pass" mariadb-dump --host="$host" --port="$port" --user="$user" \
      --single-transaction --hex-blob --triggers --skip-lock-tables \
      --default-character-set=utf8mb4 "$name" > "$CURRENT_TMP"; then
    rm -f "$CURRENT_TMP"
    CURRENT_TMP=""
    echo "MariaDB backup failed, kept the older backups." >&2
    return 1
  fi
  if ! tail -n 1 "$CURRENT_TMP" | grep -q "Dump completed"; then
    rm -f "$CURRENT_TMP"
    CURRENT_TMP=""
    echo "MariaDB backup is incomplete, kept the older backups." >&2
    return 1
  fi
  gzip -f "$CURRENT_TMP"
  chmod 600 "${CURRENT_TMP}.gz"
  mv "${CURRENT_TMP}.gz" "$DIR/seres-mariadb-$stamp.sql.gz"
  chmod 600 "$DIR/seres-mariadb-$stamp.sql.gz"
  CURRENT_TMP=""
  echo "Backup saved: seres-mariadb-$stamp.sql.gz ($(du -h "$DIR/seres-mariadb-$stamp.sql.gz" | cut -f1))"
  ls -1t "$DIR"/seres-mariadb-*.sql.gz | tail -n +"$((KEEP + 1))" | while read -r old; do
    rm -f "$old" && echo "Removed old backup: ${old##*/}"
  done
}

backup() {
  if [ -n "$DATABASE_URL" ]; then
    backup_mariadb
    return
  fi
  if [ ! -f "$DB" ]; then
    echo "No database at $DB yet, nothing to back up."
    return 0
  fi
  stamp="$(date +%Y-%m-%d_%H%M)"
  CURRENT_TMP="$(mktemp "$DIR/.users-$stamp.XXXXXX")"
  # .backup makes a consistent copy while SereS keeps running.
  sqlite3 -cmd ".timeout 15000" "$DB" ".backup '$CURRENT_TMP'"
  if [ "$(sqlite3 -cmd ".timeout 15000" "$CURRENT_TMP" 'PRAGMA integrity_check;')" != "ok" ]; then
    rm -f "$CURRENT_TMP"
    CURRENT_TMP=""
    echo "Backup failed the integrity check, kept the older backups." >&2
    return 1
  fi
  gzip -f "$CURRENT_TMP"
  chmod 600 "${CURRENT_TMP}.gz"
  mv "${CURRENT_TMP}.gz" "$DIR/users-$stamp.db.gz"
  chmod 600 "$DIR/users-$stamp.db.gz"
  CURRENT_TMP=""
  echo "Backup saved: users-$stamp.db.gz ($(du -h "$DIR/users-$stamp.db.gz" | cut -f1))"
  # Only the newest $KEEP backups stay.
  ls -1t "$DIR"/users-*.db.gz | tail -n +"$((KEEP + 1))" | while read -r old; do
    rm -f "$old" && echo "Removed old backup: ${old##*/}"
  done
}

# Private folder for the plain files; cleanup removes it. Interrupted runs must
# not look successful, or a cut-off copy would count as a backup.
start_work() {
  SIGNAL_EXIT=1
  find "$DIR" -maxdepth 1 -name '.offsite.*' -mmin +1440 -exec rm -rf {} +
  WORK="$(mktemp -d "$DIR/.offsite.XXXXXX")"
  mkdir "$WORK/files"
}

export_offsite() {
  recipient="${OFFSITE_BACKUP_RECIPIENT:-}"
  case "$recipient" in
    age1*) ;;
    *) echo "OFFSITE_BACKUP_RECIPIENT is not set, run deploy/offsite-backup.sh setup." >&2; return 1 ;;
  esac
  start_work
  tar -xf - -C "$WORK/files"
  # The normal backup, but into the work folder: ./backups stays as it is.
  DIR="$WORK/files"
  backup >&2
  set -- "$WORK"/files/*.gz
  if [ ! -f "$1" ]; then
    echo "There is no database to back up." >&2
    return 1
  fi
  tar -cf "$WORK/copy.tar" -C "$WORK/files" .
  rm -rf "$WORK/files"
  age -r "$recipient" -o "$WORK/copy.age" "$WORK/copy.tar"
  rm -f "$WORK/copy.tar"
  cat "$WORK/copy.age"
}

unpack_offsite() {
  IFS= read -r secret
  start_work
  cat > "$WORK/copy.age"
  if ! printf '%s\n' "$secret" | age -d -i - -o "$WORK/copy.tar" "$WORK/copy.age"; then
    echo "Can't decrypt this copy: wrong key or damaged file." >&2
    return 1
  fi
  rm -f "$WORK/copy.age"
  tar -xf "$WORK/copy.tar" -C "$WORK/files"
  rm -f "$WORK/copy.tar"
  set -- "$WORK"/files/*.gz
  if [ ! -f "$1" ] || [ ! -f "$WORK/files/.env" ]; then
    echo "This copy has no database or no settings." >&2
    return 1
  fi
  gunzip -t "$1"
  rm -rf "$DIR/.restore"
  mkdir "$DIR/.restore"
  mv "$1" "$DIR/.restore/"
  tar -cf - -C "$WORK/files" .
}

restore_db() {
  set -- "$DIR"/.restore/*.gz
  case "$1" in
    *.sql.gz)
      if [ -z "$DATABASE_URL" ]; then
        echo "This copy is from MariaDB, but SERES_DATABASE_URL is not set." >&2
        return 1
      fi
      parse_database_url
      gunzip -c "$1" > "$DIR/.restore/dump.sql"
      MYSQL_PWD="$pass" mariadb --host="$host" --port="$port" --user="$user" \
        --default-character-set=utf8mb4 --max-allowed-packet=64M "$name" < "$DIR/.restore/dump.sql"
      ;;
    *.db.gz)
      if [ -n "$DATABASE_URL" ]; then
        echo "This copy is from SQLite, but SERES_DATABASE_URL is set." >&2
        return 1
      fi
      CURRENT_TMP="$DB.restoring"
      gunzip -c "$1" > "$CURRENT_TMP"
      if [ "$(sqlite3 "$CURRENT_TMP" 'PRAGMA integrity_check;')" != "ok" ]; then
        echo "The database in this copy is damaged, nothing was changed." >&2
        return 1
      fi
      # Keep what was there before, together with its write-ahead log.
      old="$DB.before-restore-$(date +%Y-%m-%d_%H%M%S)"
      for suffix in "" -wal -shm; do
        if [ -f "$DB$suffix" ]; then mv "$DB$suffix" "$old$suffix"; fi
      done
      mv "$CURRENT_TMP" "$DB"
      CURRENT_TMP=""
      ;;
    *)
      echo "Nothing to restore, run deploy/offsite-backup.sh restore." >&2
      return 1
      ;;
  esac
  rm -rf "$DIR/.restore"
  echo "Database restored."
}

if ! touch "$DIR/.write-test" 2>/dev/null; then
  echo "Can't write to $DIR. Create the folder as the SereS user: mkdir -p backups" >&2
  exit 1
fi
rm -f "$DIR/.write-test"

if [ "${1:-}" = "now" ]; then
  backup
  exit
fi

case "${1:-}" in
  export) export_offsite; exit ;;
  unpack) unpack_offsite; exit ;;
  restore-db) SIGNAL_EXIT=1; restore_db; exit ;;
esac

echo "Backing up every $DAYS days, keeping $KEEP backups."
while [ "$STOP" -eq 0 ]; do
  if [ -n "$DATABASE_URL" ]; then
    newest="$(ls -1t "$DIR"/seres-mariadb-*.sql.gz 2>/dev/null | head -n 1 || true)"
  else
    newest="$(ls -1t "$DIR"/users-*.db.gz 2>/dev/null | head -n 1 || true)"
  fi
  # Due when there is no backup yet or the newest is at least $DAYS days old.
  if [ -z "$newest" ] || [ -n "$(find "$newest" -mtime +"$((DAYS - 1))")" ]; then
    backup || true
  fi
  sleep 3600 &
  SLEEP_PID=$!
  wait "$SLEEP_PID" || true
  SLEEP_PID=""
done
