#!/bin/sh
# Builds the pages and puts the tutorial next to them in _site/, ready for any static host.
# The tutorial's scripts and planning notes stay in the repository only.
set -eu
cd "$(dirname "$0")/.."
# On Vercel the repository's address comes from the project's own connection (a fork links to itself).
if [ -z "${REPOSITORY_URL:-}" ] && [ -n "${VERCEL_GIT_REPO_OWNER:-}" ]; then
  export REPOSITORY_URL="https://github.com/$VERCEL_GIT_REPO_OWNER/$VERCEL_GIT_REPO_SLUG"
fi
export ASTRO_TELEMETRY_DISABLED=1
npm run build --prefix site
rm -rf _site
mkdir -p _site/tutorial
cp -R site/dist/. _site/
cp -R tutorial/index.html tutorial/assets tutorial/content tutorial/media _site/tutorial/
