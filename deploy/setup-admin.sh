#!/usr/bin/env bash
# Sets up the SereS admin panel as its own Docker container (seres-admin).
#
# The admin panel gets its own address (e.g. https://admin.seres-chat.com) and
# is never reachable through the chat address. Sign-in only with a Microsoft
# account of your organization (Microsoft Entra ID), and only for the accounts
# you allow here.
#
# Usage (in the SereS folder, next to docker-compose.yml):
#   ./deploy/setup-admin.sh
# Run it again at any time to change the settings; current values are offered
# as defaults. Writes admin.env (readable only by you, never committed) and
# adds COMPOSE_PROFILES=admin to .env, so the usual update
#   git pull && docker compose build && docker compose up -d
# keeps the admin container up to date too.

set -euo pipefail

cd "$(dirname "$0")/.."
[[ -f docker-compose.yml ]] || { echo "ERROR: docker-compose.yml not found" >&2; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "ERROR: docker compose is not installed" >&2; exit 1; }

ENV_FILE=admin.env
GUID_RE='^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'

# Current value of a setting in a file (without sourcing it).
current() {
  local file="$1" key="$2"
  [[ -f "$file" ]] || return 0
  # A missing key is fine (grep finds nothing): never stop the script here.
  { grep -E "^${key}=" "$file" || true; } | tail -n1 | cut -d= -f2- | sed -e 's/^"//' -e 's/"$//'
}

ask() {
  local prompt="$1" default="$2" answer
  if [[ -n "$default" ]]; then
    read -r -p "$prompt [$default]: " answer
    echo "${answer:-$default}"
  else
    read -r -p "$prompt: " answer
    echo "$answer"
  fi
}

ask_secret() {
  local prompt="$1" default="$2" answer
  if [[ -n "$default" ]]; then
    read -r -s -p "$prompt [Enter = keep the current one]: " answer
  else
    read -r -s -p "$prompt: " answer
  fi
  echo >&2
  echo "${answer:-$default}"
}

host_of() { sed -E 's#^[a-zA-Z]+://##; s#[/:].*$##' <<<"$1" | tr 'A-Z' 'a-z'; }

echo "SereS admin panel setup"
echo "======================="
echo

URL=$(ask "Address of the admin panel (its own subdomain, https://...)" "$(current "$ENV_FILE" ADMIN_PUBLIC_URL)")
URL="${URL%/}"
# "panel.example.com" without a scheme: use https.
[[ "$URL" == *://* ]] || URL="https://$URL"
[[ "$URL" =~ ^https://[^/]+$ ]] || { echo "ERROR: must look like https://admin.example.com (https, no path)" >&2; exit 1; }
CHAT_URL=$(current .env PUBLIC_URL)
if [[ -n "$CHAT_URL" && "$(host_of "$URL")" == "$(host_of "$CHAT_URL")" ]]; then
  echo "ERROR: the admin panel needs its own address, not the chat address ($CHAT_URL)." >&2
  exit 1
fi

cat <<INFO

In the Azure portal (https://entra.microsoft.com):
  1. App registrations -> New registration
     - Name: SereS Admin
     - Supported account types: "Accounts in this organizational directory only"
       (single tenant)
     - Redirect URI: Web, $URL/api/admin/auth/callback
  2. Certificates & secrets -> New client secret (copy the "Value").
  3. Who is admin is decided in Microsoft (recommended):
     a) App roles -> Create app role: display name "SereS Admin",
        allowed member types "Users/Groups", value "SeresAdmin", enabled.
     b) Enterprise applications -> SereS Admin -> Properties ->
        "Assignment required" = Yes.
     c) Enterprise applications -> SereS Admin -> Users and groups ->
        Add user/group -> pick the admins, role "SeresAdmin".
     Only accounts with this role get in; remove someone there to lock them out.
  4. Recommended: a Conditional Access policy that requires MFA for this app.
  Optional extra lock: object IDs (Users -> the person -> "Object ID").

INFO

TENANT=$(ask "Directory (tenant) ID" "$(current "$ENV_FILE" ADMIN_ENTRA_TENANT_ID)")
[[ "$TENANT" =~ $GUID_RE ]] || { echo "ERROR: the tenant ID is a GUID (not 'common' or a domain)" >&2; exit 1; }
CLIENT=$(ask "Application (client) ID" "$(current "$ENV_FILE" ADMIN_ENTRA_CLIENT_ID)")
[[ "$CLIENT" =~ $GUID_RE ]] || { echo "ERROR: the client ID is a GUID" >&2; exit 1; }
SECRET=$(ask_secret "Client secret (value)" "$(current "$ENV_FILE" ADMIN_ENTRA_CLIENT_SECRET)")
[[ -n "$SECRET" ]] || { echo "ERROR: the client secret is needed" >&2; exit 1; }
DEFAULT_ROLE=$(current "$ENV_FILE" ADMIN_REQUIRED_ROLE)
[[ -f "$ENV_FILE" ]] || DEFAULT_ROLE=SeresAdmin
ROLE=$(ask "App role the admins have in Microsoft (value, empty = none)" "$DEFAULT_ROLE")
OIDS=$(ask "Optional: also limit to these object IDs (comma separated, empty = everyone with the role)" "$(current "$ENV_FILE" ADMIN_ALLOWED_OIDS)")
OIDS="${OIDS// /}"
if [[ -z "$OIDS" && -z "$ROLE" ]]; then
  echo "ERROR: enter the app role (or at least one object ID), otherwise nobody gets in." >&2
  exit 1
fi
IFS=',' read -r -a OID_LIST <<<"$OIDS"
for oid in "${OID_LIST[@]}"; do
  [[ -z "$oid" || "$oid" =~ $GUID_RE ]] || { echo "ERROR: '$oid' is not an object ID (GUID)" >&2; exit 1; }
done
IPS=$(ask "Optional: only allow these IP addresses (comma separated, empty = all)" "$(current "$ENV_FILE" ADMIN_ALLOWED_IPS)")
PORT=$(ask "Local port of the admin container" "$(current "$ENV_FILE" ADMIN_PORT)")
PORT="${PORT:-2323}"
[[ "$PORT" =~ ^[0-9]+$ ]] || { echo "ERROR: the port must be a number" >&2; exit 1; }
CHAT_PORT=$(current .env PORT)
[[ "$PORT" != "${CHAT_PORT:-2222}" ]] || { echo "ERROR: port $PORT is used by the chat server" >&2; exit 1; }

umask 077
TMP=$(mktemp "$ENV_FILE.XXXXXX")
cat >"$TMP" <<CONF
# SereS admin panel (written by deploy/setup-admin.sh). Never commit this file.
ADMIN_PUBLIC_URL=$URL
ADMIN_ENTRA_TENANT_ID=$TENANT
ADMIN_ENTRA_CLIENT_ID=$CLIENT
ADMIN_ENTRA_CLIENT_SECRET=$SECRET
ADMIN_ALLOWED_OIDS=$OIDS
ADMIN_REQUIRED_ROLE=$ROLE
ADMIN_ALLOWED_IPS=$IPS
# Only on localhost; a reverse proxy / Cloudflare tunnel publishes it.
HOST=127.0.0.1
ADMIN_PORT=$PORT
SERES_EXTRA_HOST=::1
CONF
mv "$TMP" "$ENV_FILE"
chmod 600 "$ENV_FILE"
echo "Wrote $ENV_FILE"

touch .env
if ! grep -qE '^COMPOSE_PROFILES=.*admin' .env; then
  if grep -qE '^COMPOSE_PROFILES=' .env; then
    sed -i -E 's/^COMPOSE_PROFILES=(.*)$/COMPOSE_PROFILES=\1,admin/' .env
  else
    printf '\n# Also start the admin panel (deploy/setup-admin.sh).\nCOMPOSE_PROFILES=admin\n' >>.env
  fi
  echo "Added COMPOSE_PROFILES=admin to .env"
fi

echo
echo "Building and starting the admin container ..."
docker compose build seres
docker compose --profile admin up -d seres-admin
docker compose --profile admin ps seres-admin

cat <<DONE

Done. Last step: publish http://localhost:$PORT under $URL
  - Cloudflare tunnel: add a public hostname $(host_of "$URL") -> http://localhost:$PORT
  - nginx / Caddy: a separate server block for $(host_of "$URL") -> 127.0.0.1:$PORT
Do NOT route it through the chat address.

Then open $URL and sign in with Microsoft.
If an account is refused, give it the app role in Microsoft (Enterprise
applications -> SereS Admin -> Users and groups). The page also shows its
object ID, in case you use the object ID list.
DONE
