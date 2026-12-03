#!/bin/sh
# Imports the demo store (store.fga.yaml) into OpenFGA once. Used by the openfga-init service of
# docker/docker-compose.yml; idempotent, so "docker compose up" can run it again without creating a second store
# (the gateway refuses ambiguous store names).
set -eu

api="${FGA_API_URL:-http://openfga:8080}"
name="mcp-auth-gateway"

for attempt in $(seq 1 30); do
  if stores=$(fga store list --api-url "$api" 2>/dev/null); then
    break
  fi
  [ "$attempt" -eq 30 ] && { echo "OpenFGA at $api is not reachable." >&2; exit 1; }
  sleep 1
done

if echo "$stores" | grep -q "\"name\":\"$name\""; then
  echo "Store '$name' already exists."
  exit 0
fi

if ! output=$(fga store import --file /store/store.fga.yaml --api-url "$api" --max-tuples-per-write 50 2>&1); then
  echo "$output" >&2
  exit 1
fi
echo "Store '$name' imported."
