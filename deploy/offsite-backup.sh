#!/usr/bin/env bash
# Encrypted copies of SereS (database with attachments, .env and admin.env) for
# another machine, so nothing is lost when this server breaks. The other
# machine fetches them with deploy/home-backup.sh.
#
# Run in the SereS folder on the server:
#   ./deploy/offsite-backup.sh setup 'ssh-ed25519 AAAA...'
#       allow the machine with this SSH key to fetch copies (and nothing else)
#   ./deploy/offsite-backup.sh restore FILE
#       put a copy back, on this or on a new server
#   ./deploy/offsite-backup.sh send
#       write a fresh copy to stdout (this is what the other machine calls)
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
ROOT="$(pwd -P)"

fail() { echo "ERROR: $*" >&2; exit 1; }

backup_run() { docker compose run --rm -T "$@"; }

# Packs the settings that exist into a tar on stdout.
pack_settings() {
  local files=(.env)
  if [ -f admin.env ]; then files+=(admin.env); fi
  tar -cf - "${files[@]}"
}

setup() {
  local key="${1:-}" pattern='^ssh-ed25519 [A-Za-z0-9+/=]+( [A-Za-z0-9@._-]+)?$'
  [[ "$key" =~ $pattern ]] || fail "Give the key that home-backup.sh showed, in quotes."
  [ -z "${SUDO_USER:-}" ] || fail "Run this without sudo, as the user the home server signs in as."
  [ -f .env ] || fail "There is no .env here. Set up SereS first."
  [[ "$ROOT" =~ ^[A-Za-z0-9._/-]+$ ]] || fail "The path of the SereS folder has special characters: $ROOT"

  docker compose build backup

  if ! grep -q '^OFFSITE_BACKUP_RECIPIENT=age1' .env; then
    local pair secret recipient typed
    pair="$(backup_run --entrypoint age-keygen backup 2>/dev/null)"
    secret="$(grep '^AGE-SECRET-KEY-' <<<"$pair")"
    recipient="$(sed -n 's/^# public key: //p' <<<"$pair")"
    [[ "$recipient" == age1* ]] || fail "Could not create the key."
    echo
    echo "Secret key for restoring. It is shown only now and saved nowhere."
    echo "Put it into your password manager. Without it the copies are useless:"
    echo
    echo "  $secret"
    echo
    read -rp "Saved? Type its last 6 characters: " typed
    [ "${typed^^}" = "${secret: -6}" ] || fail "That does not match. Nothing was changed, start again."
    # Rewrite in place so the owner and mode of .env stay.
    local rest
    rest="$(grep -v '^OFFSITE_BACKUP_RECIPIENT=' .env || true)"
    printf '%s\nOFFSITE_BACKUP_RECIPIENT=%s\n' "$rest" "$recipient" > .env
  fi

  # "restrict" and "command" limit this key to fetching encrypted copies.
  local auth="$HOME/.ssh/authorized_keys" blob
  blob="$(cut -d' ' -f2 <<<"$key")"
  mkdir -p "$HOME/.ssh"
  chmod 700 "$HOME/.ssh"
  touch "$auth"
  chmod 600 "$auth"
  if [ -s "$auth" ] && [ -n "$(tail -c 1 "$auth")" ]; then echo >> "$auth"; fi
  if grep -qF "$blob" "$auth"; then
    echo "This key is already in $auth, left as it is."
  else
    printf 'restrict,command="%s/deploy/offsite-backup.sh send" %s\n' "$ROOT" "$key" >> "$auth"
  fi

  echo
  echo "Done. The home server can now fetch copies as user $(id -un)."
  if [ -r /etc/ssh/ssh_host_ed25519_key.pub ]; then
    echo "It will ask about this server's fingerprint, which must be:"
    ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub | cut -d' ' -f2
  fi
}

send() {
  pack_settings | backup_run backup export
}

restore() {
  local file="${1:-}" secret answer stamp tmp name
  [ -f "$file" ] || fail "File not found: $file"
  [ "$(head -c 21 "$file")" = "age-encryption.org/v1" ] || fail "This is not a SereS copy: $file"
  mkdir -p data backups
  if [ "$(id -u)" = 0 ]; then chown 1000:1000 data backups; fi
  # A new server has no settings yet, but docker compose needs the file.
  if [ ! -f .env ]; then (umask 077; : > .env); fi

  echo "This replaces the database and the settings of the SereS in $ROOT."
  echo "What is there now is kept (*.before-restore-*), except for MariaDB."
  read -rp "Type yes to go on: " answer
  [ "$answer" = yes ] || fail "Stopped, nothing was changed."
  read -rsp "Secret key (AGE-SECRET-KEY-...): " secret
  echo

  docker compose build backup
  tmp="$(mktemp -d)"
  # shellcheck disable=SC2064
  trap "rm -rf '$tmp'" EXIT
  # Decrypts and checks everything before SereS is stopped.
  { printf '%s\n' "$secret"; cat "$file"; } | backup_run backup unpack > "$tmp/settings.tar"
  mkdir "$tmp/settings"
  tar -xf "$tmp/settings.tar" -C "$tmp/settings"
  [ -s "$tmp/settings/.env" ] || fail "The copy has no settings."

  docker compose --profile '*' down
  stamp="$(date +%Y-%m-%d_%H%M%S)"
  for name in .env admin.env; do
    [ -f "$tmp/settings/$name" ] || continue
    if [ -s "$name" ]; then cp -p "$name" "$name.before-restore-$stamp"; fi
    (umask 077; cat "$tmp/settings/$name" > "$name")
  done

  if grep -q '^SERES_DATABASE_URL=.' .env; then
    docker compose up -d --wait mariadb
  fi
  backup_run backup restore-db
  docker compose up -d --build
  echo
  echo "SereS runs again with the data from ${file##*/}."
}

case "${1:-}" in
  setup) setup "${2:-}" ;;
  send) send ;;
  restore) restore "${2:-}" ;;
  *) sed -n '2,14p' "$0"; exit 1 ;;
esac
