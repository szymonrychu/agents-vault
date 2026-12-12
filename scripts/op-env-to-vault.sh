#!/usr/bin/env bash
# Export op-env variables (loaded by `op_env_dotfile -t all`) into agents-vault entries.
# Usage: op-env-to-vault.sh [--dry-run] [--map FILE]
# Values are read from the environment by jq and piped to curl; they never reach argv or output.
set -euo pipefail

usage() { echo "usage: $0 [--dry-run] [--map FILE]" >&2; exit 2; }

dry_run=0
map="$(dirname "$0")/op-env-map.tsv"
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) dry_run=1 ;;
    --map) [ $# -ge 2 ] || usage; map="$2"; shift ;;
    *) usage ;;
  esac
  shift
done
[ -r "$map" ] || { echo "map not readable: $map" >&2; exit 2; }

tmp="$(mktemp -d)"
pf_pid=""
# shellcheck disable=SC2317,SC2329 # invoked by the EXIT trap
cleanup() {
  if [ -n "$pf_pid" ]; then kill "$pf_pid" 2>/dev/null || true; fi
  rm -rf "$tmp"
}
trap cleanup EXIT

if [ -n "${VAULT_URL:-}" ]; then
  base="${VAULT_URL%/}"
else
  kubectl -n agents port-forward svc/agents-vault-web :80 >"$tmp/pf.log" 2>&1 &
  pf_pid=$!
  port=""
  for _ in $(seq 1 50); do
    port="$(sed -n 's/^Forwarding from 127\.0\.0\.1:\([0-9]*\) .*/\1/p' "$tmp/pf.log" | head -n1)"
    [ -n "$port" ] && break
    kill -0 "$pf_pid" 2>/dev/null || break
    sleep 0.2
  done
  [ -n "$port" ] || { echo "port-forward failed" >&2; cat "$tmp/pf.log" >&2; exit 1; }
  base="http://127.0.0.1:$port/vault/v1"
fi

# api METHOD PATH: request body (if any) on stdin; prints the HTTP status, response in $tmp/resp.
api() {
  if [ "$1" = GET ] || [ "$1" = DELETE ]; then
    curl -sS -o "$tmp/resp" -w '%{http_code}' -X "$1" "$base$2" || echo 000
  else
    curl -sS -o "$tmp/resp" -w '%{http_code}' -X "$1" --data @- \
      -H 'Content-Type: application/json' "$base$2" || echo 000
  fi
}

failed=0
fail() {
  local code
  code="$(jq -r '.error.code // empty' "$tmp/resp" 2>/dev/null || true)"
  echo "failed $1: HTTP $2${code:+ $code}"
  failed=1
}

status="$(api GET /entries)"
[ "$status" = 200 ] || { fail "(list entries)" "$status"; exit 1; }
cp "$tmp/resp" "$tmp/entries.json"

# Map rows without comments or blank lines; entries in first-seen order.
grep -v -e '^#' -e '^[[:space:]]*$' "$map" >"$tmp/map.tsv" || true
cut -f1 "$tmp/map.tsv" | awk '!seen[$0]++' >"$tmp/entries.txt"

# bash 3.2 (macOS) safe: no mapfile; fd 3 so curl/jq stdin stays free.
while IFS= read -r entry <&3; do
  rows="$(jq -Rn --arg e "$entry" '[inputs | split("\t") | select(.[0] == $e)
    | {env: .[1], protected: (.[2] == "yes"), desc: .[3]}]' <"$tmp/map.tsv")"

  missing="$(jq -r '[.[].env | select(($ENV[.] // "") == "")] | join(" ")' <<<"$rows")"
  if [ -n "$missing" ]; then echo "skipped $entry: missing $missing"; continue; fi

  id="$(jq -r --arg e "$entry" 'first(.[] | select(.name == $e) | .id) // empty' "$tmp/entries.json")"

  if [ -z "$id" ]; then
    if [ "$dry_run" = 1 ]; then echo "would create $entry"; continue; fi
    status="$(jq -n --arg name "$entry" --argjson rows "$rows" '{
      name: $name, labels: ["op-env"],
      description: ("Exported from op-env (1Password). " + ($rows | map("\(.env): \(.desc); ") | add)),
      envs: ($rows | map({env, protected, value: $ENV[.env]}))}' | api POST /entries)"
    if [ "$status" = 201 ]; then echo "created $entry"; else fail "$entry" "$status"; fi
    continue
  fi

  diff="$(jq -r --arg id "$id" --argjson rows "$rows" '
    ($rows | map("\(.env)\(if .protected then "(protected)" else "" end)")) as $m
    | (first(.[] | select(.id == $id)).envs
       | map("\(.env)\(if .protected then "(protected)" else "" end)")) as $v
    | if ($m | sort) == ($v | sort) then empty
      else "only in map: \($m - $v | join(" ")); only in vault: \($v - $m | join(" "))" end
  ' "$tmp/entries.json")"
  if [ -n "$diff" ]; then echo "skipped $entry: env set differs ($diff)"; continue; fi

  if [ "$dry_run" = 1 ]; then echo "would update $entry"; continue; fi
  ok=1
  if jq -e 'any(.protected)' <<<"$rows" >/dev/null; then
    status="$(jq -n --argjson rows "$rows" '{values: ($rows | map(select(.protected)
      | {key: .env, value: $ENV[.env]}) | from_entries)}' | api PUT "/entries/$id/value")"
    [ "$status" = 200 ] || { fail "$entry" "$status"; ok=0; }
  fi
  if [ "$ok" = 1 ] && jq -e 'any(.protected | not)' <<<"$rows" >/dev/null; then
    status="$(jq -n --argjson rows "$rows" '{envs: ($rows | map(select(.protected | not)
      | {key: .env, value: $ENV[.env]}) | from_entries)}' | api PATCH "/entries/$id")"
    [ "$status" = 200 ] || { fail "$entry" "$status"; ok=0; }
  fi
  if [ "$ok" = 1 ]; then echo "updated $entry"; fi
done 3<"$tmp/entries.txt"

exit "$failed"
