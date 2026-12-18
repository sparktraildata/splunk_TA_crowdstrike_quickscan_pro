#!/bin/bash
# CrowdStrike Quick Scan Pro - API test script
# Works in WSL, Linux and Git Bash on Windows. No jq needed.
# - Token is extracted with sed (no Python needed)
# - Parts 2/3 use Python if a working one is found (python3, python, or py -3),
#   otherwise they fall back to raw JSON + grep
# Run with:  bash quickscan.sh
# If you see "$'\r': command not found", run:  sed -i 's/\r$//' quickscan.sh

set -uo pipefail

command -v curl >/dev/null 2>&1 || { echo "ERROR: curl not found."; exit 1; }

# Find a Python that actually runs (Git Bash's python3 is often a Windows Store stub)
PY=""
for c in "python3" "python" "py -3"; do
  if $c -c "print(1)" >/dev/null 2>&1; then PY="$c"; break; fi
done
[ -n "$PY" ] && echo "Using Python: $PY" || echo "No working Python found - using raw JSON output."

# Run a Python expression against JSON on stdin ("d" = parsed JSON); strip Windows \r
pyjson() { $PY -c "import sys, json; d = json.load(sys.stdin); $1" | tr -d '\r'; }


### PART 1 - GET A TOKEN

export BASE="${BASE:-https://api.us-2.crowdstrike.com}"   # us-1: https://api.crowdstrike.com | eu-1: https://api.eu-1.crowdstrike.com
export FALCON_CLIENT_ID="${FALCON_CLIENT_ID:-<CLIENT_ID>}"   # or: export FALCON_CLIENT_ID=... before running

if [ -z "${FALCON_CLIENT_SECRET:-}" ]; then
  read -rs -p "Client secret: " FALCON_CLIENT_SECRET; echo
  export FALCON_CLIENT_SECRET
fi

TOKEN_RESPONSE=$(curl -s -X POST "$BASE/oauth2/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "client_id=$FALCON_CLIENT_ID" \
  --data-urlencode "client_secret=$FALCON_CLIENT_SECRET")

# Extract access_token without Python/jq (works even if the JSON is pretty-printed)
TOKEN=$(printf '%s' "$TOKEN_RESPONSE" | tr -d '\r\n' \
  | sed -n 's/.*"access_token"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')

if [ -z "$TOKEN" ]; then
  echo "ERROR: could not get a token. Response was:"
  printf '%s\n' "$TOKEN_RESPONSE"
  exit 1
fi
echo "Token OK: $(echo "$TOKEN" | cut -c1-20)..."


### PART 2 - GET THE LATEST SCAN ID'S FROM THE LAST 24 HOURS

START=$(date -u -d '24 hours ago' +%Y-%m-%dT%H:%M:%SZ)
END=$(date -u +%Y-%m-%dT%H:%M:%SZ)
echo "Window: $START -> $END"

QUERY_RESPONSE=$(curl -s -w '\n%{http_code}' -G "$BASE/quickscanpro/queries/scans/v1" \
  -H "Authorization: Bearer $TOKEN" \
  --data-urlencode "filter=updated_timestamp:>='$START'+updated_timestamp:<'$END'" \
  --data-urlencode "limit=100" \
  --data-urlencode "sort=created_timestamp|asc")
QUERY_STATUS=$(printf '%s' "$QUERY_RESPONSE" | tail -n1)
QUERY_RESPONSE=$(printf '%s' "$QUERY_RESPONSE" | sed '$d')
echo "Query HTTP status: $QUERY_STATUS"

if [ -n "$PY" ]; then
  printf '%s' "$QUERY_RESPONSE" | pyjson '
print(json.dumps({
    "total": d.get("meta", {}).get("pagination", {}).get("total"),
    "errors": d.get("errors"),
    "ids": (d.get("resources") or [])[:5],
}, indent=2))'
  IDS=$(printf '%s' "$QUERY_RESPONSE" | pyjson 'print("&".join("ids=" + i for i in (d.get("resources") or [])[:3]))')
else
  printf '%s\n' "$QUERY_RESPONSE"
  IDS=$(printf '%s' "$QUERY_RESPONSE" | tr -d '\r\n' \
    | grep -o '"resources"[[:space:]]*:[[:space:]]*\[[^]]*\]' \
    | grep -o '"[^"]*"' | sed 1d | tr -d '"' | head -3 | sed 's/^/ids=/' | paste -sd'&' -)
fi


### PART 3 - GET THE RESULTS FROM SOME OF THOSE SCAN ID'S

if [ -z "$IDS" ]; then
  echo "No scan IDs returned for this window - nothing to look up."
  exit 0
fi

ENTITY_RESPONSE=$(curl -s "$BASE/quickscanpro/entities/scans/v1?$IDS" -H "Authorization: Bearer $TOKEN")

if [ -n "$PY" ]; then
  printf '%s' "$ENTITY_RESPONSE" | pyjson 'r = d.get("resources") or []; print(json.dumps(r[0] if r else d, indent=2))'
else
  printf '%s\n' "$ENTITY_RESPONSE"
fi
