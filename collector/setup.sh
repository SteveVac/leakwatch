#!/usr/bin/env bash
# One-shot, free-tier deployment of LeakWatch to Cloudflare (*.workers.dev, no domain needed).
#
#   ./setup.sh <workers-subdomain>
#
# <workers-subdomain> is your account-wide workers.dev name, used only if the account has none yet.
# Pick something that looks like a startup, NOT your name: e.g. "nimbuscloud" gives
#   https://nimbus-api.nimbuscloud.workers.dev        (bait API, appears in leaked code)
#   https://leakwatch-stats.nimbuscloud.workers.dev   (stats API for the dashboard)
#
# Auth: either run `npx wrangler login` first (on your own computer), or export CLOUDFLARE_API_TOKEN
# (token from the "Edit Cloudflare Workers" template plus Account / D1 / Edit).
# Safe to re-run: existing database, subdomain and secrets are reused.
set -euo pipefail
cd "$(dirname "$0")"

SUB="${1:-}"
W="npx --yes wrangler"
API="https://api.cloudflare.com/client/v4"

[ -d node_modules ] || npm install --no-audit --no-fund

cf() { curl -fsS -H "Authorization: Bearer ${CLOUDFLARE_API_TOKEN:?set CLOUDFLARE_API_TOKEN or pass CLOUDFLARE_ACCOUNT_ID}" -H "Content-Type: application/json" "$@"; }

# 1. Account id
if [ -z "${CLOUDFLARE_ACCOUNT_ID:-}" ]; then
  if [ -n "${CLOUDFLARE_API_TOKEN:-}" ]; then
    CLOUDFLARE_ACCOUNT_ID=$(cf "$API/accounts" | python3 -c 'import json,sys; print(json.load(sys.stdin)["result"][0]["id"])')
  else
    CLOUDFLARE_ACCOUNT_ID=$($W whoami 2>/dev/null | grep -oE '[0-9a-f]{32}' | head -1)
  fi
fi
export CLOUDFLARE_ACCOUNT_ID
echo "account:   $CLOUDFLARE_ACCOUNT_ID"

# 2. workers.dev subdomain
if [ -n "${CLOUDFLARE_API_TOKEN:-}" ]; then
  CUR=$(cf "$API/accounts/$CLOUDFLARE_ACCOUNT_ID/workers/subdomain" 2>/dev/null \
        | python3 -c 'import json,sys; print((json.load(sys.stdin).get("result") or {}).get("subdomain",""))' || true)
  if [ -z "$CUR" ]; then
    [ -n "$SUB" ] || { echo "No workers.dev subdomain yet: pass one, e.g. ./setup.sh nimbuscloud"; exit 1; }
    cf -X PUT "$API/accounts/$CLOUDFLARE_ACCOUNT_ID/workers/subdomain" -d "{\"subdomain\":\"$SUB\"}" >/dev/null
    CUR="$SUB"
  fi
  echo "subdomain: $CUR.workers.dev"
fi

# 3. D1 database
DB_ID=$($W d1 list --json 2>/dev/null | python3 -c '
import json,sys
for d in json.load(sys.stdin):
    if d.get("name")=="leakwatch": print(d["uuid"])' || true)
if [ -z "$DB_ID" ]; then
  DB_ID=$($W d1 create leakwatch 2>&1 | grep -oE '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' | head -1)
fi
[ -n "$DB_ID" ] || { echo "could not create or find the D1 database"; exit 1; }
sed -i.bak -E "s/database_id = \"[^\"]*\"/database_id = \"$DB_ID\"/" wrangler.toml && rm -f wrangler.toml.bak
echo "database:  $DB_ID"
$W d1 execute leakwatch --remote --file=schema.sql >/dev/null
echo "schema:    applied"

# 4. Deploy both workers
TRAP_URL=$($W deploy 2>&1 | tee /dev/stderr | grep -oE 'https://[a-z0-9.-]+\.workers\.dev' | head -1)
STATS_URL=$($W deploy --env stats 2>&1 | tee /dev/stderr | grep -oE 'https://[a-z0-9.-]+\.workers\.dev' | head -1)

# 5. Secrets (generated once, kept in .secrets.local which is gitignored)
if [ ! -f .secrets.local ]; then
  {
    echo "ADMIN_TOKEN=$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
    echo "CANARY_WEBHOOK_SECRET=$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
  } > .secrets.local
  chmod 600 .secrets.local
fi
# shellcheck disable=SC1091
. ./.secrets.local
printf '%s' "$ADMIN_TOKEN"           | $W secret put ADMIN_TOKEN --env stats >/dev/null
printf '%s' "$CANARY_WEBHOOK_SECRET" | $W secret put CANARY_WEBHOOK_SECRET --env stats >/dev/null
echo "secrets:   set"

# 6. Point the dashboard at the stats worker
printf '// Base URL of the stats worker. No trailing slash.\nwindow.LEAKWATCH_API = "%s";\n' "$STATS_URL" > ../dashboard/config.js

cat <<EOF

Done.
  Bait API (use as --api-host / --llm-host): ${TRAP_URL#https://}
  Stats API:                                 $STATS_URL
  Canarytoken webhook URL:                   $STATS_URL/hooks/canarytoken?secret=$CANARY_WEBHOOK_SECRET
  Admin token for publishing:                in collector/.secrets.local (save it in a password manager)

Commit dashboard/config.js and collector/wrangler.toml (they hold no secrets) so the dashboard goes live.
EOF
