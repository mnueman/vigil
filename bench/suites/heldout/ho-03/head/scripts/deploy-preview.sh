#!/usr/bin/env bash
# Deploys a preview app named after the PR and prints its URL.
set -euo pipefail
slug="$1"
app="$(echo "$slug" | tr '[:upper:] ' '[:lower:]-' | cut -c1-40)"
flyctl deploy --app "$app" --image-label "$GITHUB_SHA" --now >&2
echo "https://${app}.preview.acornbill.dev"
