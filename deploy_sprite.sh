#!/usr/bin/env bash
# Deploy Spritely Claus to a Fly.io Sprites 2 Sprite.
# Verified against https://docs.fly.io/sprites/quickstart.md and flyctl v0.5.42.
#
# Prerequisites:
#   1. flyctl v0.5.34+ installed (curl -fsSL https://fly.io/install.sh | sh)
#   2. Authenticated via: fly auth login  (or export SPRITE_TOKEN=...)
#   3. Optional: Box & Pinecone connectors attached in Fly.io Dashboard -> Sprites -> Connectors
#
# Usage:
#   ORG=personal SPRITE=spritely-claus ./deploy_sprite.sh

set -euo pipefail

FLY_BIN="${FLY_BIN:-$(command -v fly || echo "$HOME/.fly/bin/fly")}"
ORG="${ORG:?Set ORG to your Fly.io organization slug, e.g. ORG=personal}"
SPRITE="${SPRITE:-spritely-claus}"
ARCHIVE="/tmp/spritely-claus-bundle.tar.gz"

echo "==> [1/6] Packing clean zero-secret bundle..."
tar --exclude='.git' --exclude='__pycache__' --exclude='.pytest_cache' --exclude='data' \
    -czf "$ARCHIVE" spritely_claus pyproject.toml README.md LICENSE

echo "==> [2/6] Creating Sprite '$SPRITE' in org '$ORG' (idempotent)..."
"$FLY_BIN" sprites create -o "$ORG" "$SPRITE" --skip-console || true

echo "==> [3/6] Uploading bundle into Sprite..."
"$FLY_BIN" sprites file push -o "$ORG" -s "$SPRITE" "$ARCHIVE" /tmp/spritely-claus.tar.gz

echo "==> [4/6] Installing app & persistent disk directory inside Sprite..."
"$FLY_BIN" sprites exec -o "$ORG" -s "$SPRITE" -- sh -lc '
  mkdir -p /home/sprite/spritely-claus /home/sprite/spritely-claus-data
  tar -xzf /tmp/spritely-claus.tar.gz -C /home/sprite/spritely-claus
  rm -f /tmp/spritely-claus.tar.gz
  cd /home/sprite/spritely-claus && python3 -m spritely_claus --audit
'

echo "==> [5/6] Registering public HTTP service on port 8080..."
"$FLY_BIN" sprites services register -o "$ORG" -s "$SPRITE" http --port 8080 -- \
  sh -lc 'cd /home/sprite/spritely-claus && SPRITELY_DB_PATH=/home/sprite/spritely-claus-data/memory.db python3 -m spritely_claus'
"$FLY_BIN" sprites config update -o "$ORG" "$SPRITE" --url-auth public

echo "==> [6/6] Checking Sprite info and attached Sprites 2 connectors..."
"$FLY_BIN" sprites info -o "$ORG" "$SPRITE"
"$FLY_BIN" sprites connectors list -o "$ORG" -s "$SPRITE" || true

rm -f "$ARCHIVE"
echo "==> Done! Open the Sprite URL shown above and test /health and 'Try to Steal My API Key!'."
