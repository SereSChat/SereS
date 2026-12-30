#!/usr/bin/env bash
# Runs on a home server (Ubuntu or another Linux with systemd) and fetches an
# encrypted copy of SereS every 25 hours. The home server opens the connection,
# so it needs no port forwarding and no fixed IP address.
#
#   bash home-backup.sh setup user@seres-server [options]
#       --port N    SSH port of the SereS server (default 22)
#       --dir PATH  folder for the copies (default ~/seres-backups)
#       --hours N   hours between two copies (default 25)
#       --keep N    how many copies stay (default 28)
#   seres-home-backup now      fetch a copy right away
#   seres-home-backup status   show the copies
set -euo pipefail
umask 077

CONF_DIR="$HOME/.config/seres-backup"
CONF="$CONF_DIR/config"
KEY="$CONF_DIR/id_ed25519"
INSTALLED=/usr/local/bin/seres-home-backup

fail() { echo "ERROR: $*" >&2; exit 1; }

load_config() {
  [ -f "$CONF" ] || fail "Not set up yet: bash home-backup.sh setup user@seres-server"
  # shellcheck source=/dev/null
  . "$CONF"
}

newest_copy() {
  find "$DIR" -maxdepth 1 -name 'seres-*.tar.age' | sort | tail -n 1
}

# fetch ask|yes: "ask" shows the fingerprint of an unknown server (setup only).
fetch() {
  local check="$1" batch=yes tmp file
  if [ "$check" = ask ]; then batch=no; fi
  mkdir -p "$DIR"
  exec 9> "$CONF_DIR/lock"
  flock -n 9 || fail "Another copy is being fetched right now."
  rm -f "$DIR"/.seres-*.part
  tmp="$DIR/.seres-$$.part"
  if ! ssh -T -p "$PORT" -i "$KEY" \
      -o IdentitiesOnly=yes -o BatchMode="$batch" \
      -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no \
      -o UserKnownHostsFile="$CONF_DIR/known_hosts" -o StrictHostKeyChecking="$check" \
      -o ConnectTimeout=30 -o ServerAliveInterval=30 -o ServerAliveCountMax=10 \
      "$TARGET" > "$tmp"; then
    rm -f "$tmp"
    fail "Could not fetch a copy, the older ones are kept."
  fi
  if [ "$(head -c 21 "$tmp" | tr -d '\0')" != "age-encryption.org/v1" ]; then
    rm -f "$tmp"
    fail "The server did not send a SereS copy, the older ones are kept."
  fi
  file="$DIR/seres-$(date +%Y-%m-%d_%H%M%S).tar.age"
  sync "$tmp"
  mv "$tmp" "$file"
  echo "Copy saved: $file ($(du -h "$file" | cut -f1))"
  find "$DIR" -maxdepth 1 -name 'seres-*.tar.age' | sort | head -n -"$KEEP" | while read -r old; do
    rm -f "$old"
    echo "Removed old copy: ${old##*/}"
  done
}

# The timer calls this every 15 minutes, so a copy missed while the machine was
# off or the connection was down is made up for soon.
run_if_due() {
  local newest
  newest="$(newest_copy)"
  if [ -n "$newest" ] && [ $(( $(date +%s) - $(stat -c %Y "$newest") )) -lt $(( HOURS * 3600 )) ]; then
    return 0
  fi
  fetch yes
}

status() {
  local newest
  newest="$(newest_copy)"
  [ -n "$newest" ] || fail "There is no copy in $DIR yet."
  ls -lh "$DIR"
  echo
  echo "Newest copy: $(date -r "$newest" '+%Y-%m-%d %H:%M'), next after $HOURS hours."
  if [ $(( $(date +%s) - $(stat -c %Y "$newest") )) -gt $(( (HOURS + 2) * 3600 )) ]; then
    echo "WARNING: overdue. See: journalctl -u seres-home-backup" >&2
    return 1
  fi
}

setup() {
  local PORT=22 DIR="$HOME/seres-backups" HOURS=25 KEEP=28 TARGET="${1:-}" name
  [ "$(id -u)" != 0 ] || fail "Run this as your normal user, it asks for sudo when needed."
  [[ "$TARGET" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*@[A-Za-z0-9:][A-Za-z0-9:.-]*$ ]] || fail "Give the SereS server as user@address."
  shift
  while [ $# -gt 0 ]; do
    [ $# -ge 2 ] || fail "$1 needs a value."
    case "$1" in
      --port) PORT="$2" ;;
      --dir) DIR="$2" ;;
      --hours) HOURS="$2" ;;
      --keep) KEEP="$2" ;;
      *) fail "Unknown option: $1" ;;
    esac
    shift 2
  done
  for name in PORT HOURS KEEP; do
    [[ "${!name}" =~ ^[1-9][0-9]{0,4}$ ]] || fail "$name must be a number from 1."
  done
  case "$DIR" in /*) ;; *) DIR="$PWD/$DIR" ;; esac
  command -v ssh >/dev/null || fail "ssh is missing: sudo apt install openssh-client"
  command -v systemctl >/dev/null || fail "This machine has no systemd."

  mkdir -p "$CONF_DIR"
  [ -f "$KEY" ] || ssh-keygen -q -t ed25519 -N '' -C seres-home-backup -f "$KEY"

  echo
  echo "1. On the SereS server, signed in as ${TARGET%%@*}, run this in the SereS folder:"
  echo
  echo "   git pull && ./deploy/offsite-backup.sh setup '$(cat "$KEY.pub")'"
  echo
  read -rp "2. When it says Done, press Enter here to fetch the first copy. " _
  fetch ask

  printf '%s=%q\n' TARGET "$TARGET" PORT "$PORT" DIR "$DIR" HOURS "$HOURS" KEEP "$KEEP" > "$CONF"

  echo "Installing the timer (needs sudo)."
  sudo install -m 755 "${BASH_SOURCE[0]}" "$INSTALLED"
  sudo tee /etc/systemd/system/seres-home-backup.service >/dev/null <<UNIT
[Unit]
Description=Fetch an encrypted copy of SereS when one is due
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
User=$(id -un)
ExecStart=$INSTALLED run
UNIT
  sudo tee /etc/systemd/system/seres-home-backup.timer >/dev/null <<UNIT
[Unit]
Description=Check every 15 minutes whether a SereS copy is due

[Timer]
OnBootSec=5min
OnUnitInactiveSec=15min

[Install]
WantedBy=timers.target
UNIT
  sudo chmod 644 /etc/systemd/system/seres-home-backup.service /etc/systemd/system/seres-home-backup.timer
  sudo systemctl daemon-reload
  sudo systemctl enable seres-home-backup.timer
  sudo systemctl restart seres-home-backup.timer
  # Starts the 15-minute rhythm now instead of after the next boot.
  sudo systemctl start seres-home-backup.service
  echo
  echo "Done. A copy is fetched every $HOURS hours into $DIR, the newest $KEEP stay."
}

case "${1:-}" in
  setup) shift; setup "$@" ;;
  now) load_config; fetch yes ;;
  run) load_config; run_if_due ;;
  status) load_config; status ;;
  *) sed -n '2,13p' "$0"; exit 1 ;;
esac
