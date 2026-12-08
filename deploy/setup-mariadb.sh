#!/usr/bin/env bash
# Moves SereS from the SQLite file data/users.db to MariaDB in Docker.
#
#   1. writes MariaDB passwords into .env and starts MariaDB (service
#      "mariadb" in docker-compose.yml, data in ./mariadb)
#   2. stops SereS and makes a consistent copy of data/users.db in ./backups
#   3. copies every table from that copy into MariaDB and checks the row counts
#   4. sets SERES_DATABASE_URL in .env and starts SereS on MariaDB
#
# data/users.db itself is never changed or deleted: it stays as it is, and the
# copy in ./backups is kept as well. If anything fails before step 4, SereS
# starts again on SQLite as before.
#
# Usage, in the SereS folder, after "git pull":
#   sh deploy/setup-mariadb.sh            (or bash deploy/setup-mariadb.sh)
#   sh deploy/setup-mariadb.sh --force    empty MariaDB and copy again
#
# Back to SQLite: put a # in front of SERES_DATABASE_URL in .env, then
# "docker compose up -d". SereS then uses data/users.db again (without what
# was written while it ran on MariaDB).

if [ -z "${BASH_VERSION:-}" ]; then
  exec bash "$0" "$@"
fi
set -euo pipefail

FORCE=""
for arg in "$@"; do
  case "$arg" in
    --force) FORCE="--force" ;;
    -h|--help) sed -n '2,21p' "$0"; exit 0 ;;
    *) echo "Unknown option: $arg" >&2; exit 1 ;;
  esac
done

cd "$(dirname "$0")/.."

step() { echo; echo "==> $*"; }
fail() { echo; echo "ERROR: $*" >&2; exit 1; }

# Value of KEY in .env (last one wins, quotes removed).
env_get() {
  [ -f .env ] || return 0
  grep -E "^[[:space:]]*$1=" .env | tail -n 1 | sed -E "s/^[[:space:]]*$1=//; s/^['\"]//; s/['\"]$//" || true
}

# Sets KEY=VALUE in .env: replaces an existing line, else appends it.
env_set() {
  local key="$1" value="$2" tmp
  tmp="$(mktemp .env.XXXXXX)"
  if grep -qE "^[[:space:]]*#?[[:space:]]*$key=" .env; then
    awk -v k="$key" -v v="$value" '
      !done && $0 ~ "^[[:space:]]*#?[[:space:]]*" k "=" { print k "=" v; done=1; next }
      { print }' .env > "$tmp"
  else
    cat .env > "$tmp"
    printf '%s=%s\n' "$key" "$value" >> "$tmp"
  fi
  chmod --reference=.env "$tmp" 2>/dev/null || chmod 600 "$tmp"
  mv "$tmp" .env
}

random_hex() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 24
  else
    head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'
  fi
}

port_in_use() {
  if command -v ss >/dev/null 2>&1; then
    ss -ltnH 2>/dev/null | awk '{print $4}' | grep -qE "[:.]$1\$"
  else
    (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null
  fi
}

# ---------------------------------------------------------------------------
step "Checking the setup"
command -v docker >/dev/null 2>&1 || fail "Docker is not installed."
docker compose version >/dev/null 2>&1 || fail "\"docker compose\" is missing (Docker Compose v2)."
[ -f docker-compose.yml ] || fail "Run this in the SereS folder (docker-compose.yml not found)."
[ -f .env ] || fail ".env not found. Copy .env.example to .env and fill it in first."
grep -q "seres-mariadb" docker-compose.yml || fail "docker-compose.yml has no MariaDB service yet. Run \"git pull\" first."
[ -f data/users.db ] || fail "data/users.db not found: there is no SQLite database to move."

if [ -n "$(env_get SERES_DATABASE_URL)" ] && [ -z "$FORCE" ]; then
  fail "SereS already uses MariaDB (SERES_DATABASE_URL is set in .env). Use --force to copy data/users.db again."
fi

cp -p .env ".env.before-mariadb-$(date +%Y-%m-%d_%H%M%S)"
echo "Saved a copy of .env."

# ---------------------------------------------------------------------------
step "Writing the MariaDB settings into .env"
MARIADB_PASSWORD="$(env_get MARIADB_PASSWORD)"
MARIADB_ROOT_PASSWORD="$(env_get MARIADB_ROOT_PASSWORD)"
MARIADB_PORT="$(env_get MARIADB_PORT)"
# Keep existing passwords: MariaDB in ./mariadb was set up with them.
[ -n "$MARIADB_PASSWORD" ] || MARIADB_PASSWORD="$(random_hex)"
[ -n "$MARIADB_ROOT_PASSWORD" ] || MARIADB_ROOT_PASSWORD="$(random_hex)"
if [ -z "$MARIADB_PORT" ]; then
  MARIADB_PORT=3306
  if port_in_use 3306 && ! docker ps --format '{{.Names}}' | grep -qx seres-mariadb; then
    MARIADB_PORT=3307
    echo "Port 3306 is taken (another database?), MariaDB gets port 3307."
  fi
fi
profiles="$(env_get COMPOSE_PROFILES)"
case ",$profiles," in
  *,mariadb,*) ;;
  ,,) profiles="mariadb" ;;
  *) profiles="$profiles,mariadb" ;;
esac
env_set COMPOSE_PROFILES "$profiles"
env_set MARIADB_PORT "$MARIADB_PORT"
env_set MARIADB_PASSWORD "$MARIADB_PASSWORD"
env_set MARIADB_ROOT_PASSWORD "$MARIADB_ROOT_PASSWORD"
DATABASE_URL="mysql://seres:${MARIADB_PASSWORD}@127.0.0.1:${MARIADB_PORT}/seres"
echo "MariaDB: user seres, database seres, port $MARIADB_PORT (only on this server)."

# ---------------------------------------------------------------------------
step "Building SereS and starting MariaDB"
mkdir -p mariadb backups
docker compose build seres backup
docker compose up -d mariadb
printf "Waiting for MariaDB"
for _ in $(seq 1 90); do
  status="$(docker inspect -f '{{.State.Health.Status}}' seres-mariadb 2>/dev/null || echo starting)"
  [ "$status" = "healthy" ] && break
  printf "."
  sleep 2
done
echo
[ "$status" = "healthy" ] || fail "MariaDB did not start. See: docker compose logs mariadb. SereS keeps running on SQLite."
echo "MariaDB is running."

# From here on SereS is stopped; on errors it starts again on SQLite.
restart_sqlite() {
  echo "Starting SereS again on SQLite (nothing was changed there)." >&2
  docker compose up -d seres >/dev/null 2>&1 || true
}

# ---------------------------------------------------------------------------
step "Stopping SereS and copying data/users.db"
# The backup container (and SereS) run as user 1000: ./backups must belong to
# it, also when the folder was made by root. Fixed as root inside a container,
# so no sudo is needed.
if ! docker compose run --rm --no-deps -T --user 0:0 --entrypoint sh backup -c \
    "mkdir -p /backups && chown 1000:1000 /backups && chmod 700 /backups"; then
  fail "Could not prepare ./backups (owner must be user 1000). SereS keeps running on SQLite."
fi
docker compose stop seres
stamp="$(date +%Y-%m-%d_%H%M%S)"
snapshot="users-before-mariadb-$stamp.db"
# sqlite3 .backup in the backup image (same user as SereS) makes a consistent
# copy; data/users.db is only read.
if ! docker compose run --rm --no-deps -T --entrypoint sh backup -c \
    "sqlite3 -cmd '.timeout 15000' /data/users.db \".backup '/backups/$snapshot'\" && \
     test \"\$(sqlite3 '/backups/$snapshot' 'PRAGMA integrity_check;')\" = ok && \
     chmod 600 '/backups/$snapshot'"; then
  restart_sqlite
  fail "Could not copy data/users.db."
fi
echo "Copy: backups/$snapshot"

# ---------------------------------------------------------------------------
step "Copying all data into MariaDB"
if ! docker compose run --rm --no-deps -T \
    -e SERES_DATABASE_URL="$DATABASE_URL" \
    -v "$PWD/backups:/backups:ro" \
    seres /usr/local/bin/seres-backend migrate-to-mariadb --from "/backups/$snapshot" $FORCE; then
  restart_sqlite
  fail "Copying failed (see above). SereS runs on SQLite as before."
fi

# ---------------------------------------------------------------------------
step "Starting SereS on MariaDB"
env_set SERES_DATABASE_URL "$DATABASE_URL"
docker compose up -d
printf "Waiting for SereS"
ok=""
for _ in $(seq 1 30); do
  if docker compose logs --since 2m seres 2>/dev/null | grep -q "using MariaDB" \
     && docker compose logs --since 2m seres 2>/dev/null | grep -q "listening"; then
    ok=1
    break
  fi
  printf "."
  sleep 2
done
echo
if [ -z "$ok" ]; then
  docker compose logs --tail 30 seres || true
  fail "SereS did not start on MariaDB (logs above). Back to SQLite: put a # in front of SERES_DATABASE_URL in .env and run \"docker compose up -d\"."
fi

echo
echo "Done: SereS now runs on MariaDB."
echo "  - data/users.db was not changed and stays where it is."
echo "  - Copy from just before the move: backups/$snapshot"
echo "  - MariaDB data: ./mariadb (backups now as backups/seres-mariadb-*.sql.gz)"
echo "  - Update as usual: git pull && docker compose build && docker compose up -d"
