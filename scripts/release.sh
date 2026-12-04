#!/usr/bin/env bash
# Run from an authenticated checkout of the standalone Buoy repository.
set -euo pipefail
cd "$(dirname "$0")/.."
repo=eliaskress/buoy
registry=https://registry.npmjs.org
version=$(node -p "require('./package.json').version")
test "$(git rev-parse --show-toplevel)" = "$(pwd -P)"
test "$(git branch --show-current)" = main
test -z "$(git status --porcelain)"
test "$(gh api user --jq .login)" = eliaskress
mode=${1:-all}
case "$mode" in all) npm whoami --registry="$registry" ;; --repo-only|--resume-publish) ;; *) echo "Usage: release.sh [--repo-only|--resume-publish]" >&2; exit 2 ;; esac
npm ci --ignore-scripts
npm test
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
npm pack --ignore-scripts --pack-destination "$tmp"
archive="$tmp/bjbuoy-$version.tgz"
integrity="sha512-$(openssl dgst -sha512 -binary "$archive" | openssl base64 -A)"
(cd "$tmp"; test "$(npx --yes --offline --cache "$tmp/cache" --package "$archive" buoy version)" = "$version")
remote="https://github.com/$repo.git"
if git remote get-url origin >/dev/null 2>&1; then
  test "$(git remote get-url origin)" = "$remote"
fi
if ! gh repo view "$repo" >/dev/null 2>&1; then
  gh repo create "$repo" --public
fi
test "$(gh repo view "$repo" --json visibility --jq .visibility)" = PUBLIC
if ! git remote get-url origin >/dev/null 2>&1; then git remote add origin "$remote"; fi
git push -u origin main
sha=$(git rev-parse HEAD)
wait_for_run() {
  local workflow=$1 event=$2 previous=$3 run
  for attempt in {1..30}; do
    run=$(gh run list -R "$repo" --workflow "$workflow" --commit "$sha" --event "$event" --json databaseId --jq '.[0].databaseId // empty')
    if [[ -n "$run" && "$run" != "$previous" ]]; then
      gh run watch "$run" -R "$repo" --exit-status
      return
    fi
    sleep 4
  done
  echo "GitHub has not reported a workflow run for $sha" >&2
  return 1
}
wait_for_run verify.yml push ""
GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0 git -c credential.helper= clone --quiet "$remote" "$tmp/public-clone"
test "$(git -C "$tmp/public-clone" rev-parse HEAD)" = "$sha"
(
  cd "$tmp/public-clone"
  npm ci --ignore-scripts
  mkdir "$tmp/public-fixture"
  echo 'import {createHash} from "node:crypto"; createHash("sha256");' > "$tmp/public-fixture/sample.js"
  node src/cli.mjs scan "$tmp/public-fixture" --format cbom --output "$tmp/public-cbom.json"
  node -e 'const b=require(process.argv[1]);if(b.specVersion!=="1.6" || !b.components?.length)process.exit(1)' "$tmp/public-cbom.json"
)
if [[ "$mode" = "--repo-only" ]]; then exit 0; fi
if [[ "$mode" != "--resume-publish" ]]; then
  code=$(curl -sS -o "$tmp/metadata" -w '%{http_code}' "$registry/bjbuoy/$version")
  case "$code" in
    404) npm publish "$archive" --registry="$registry" --access public --tag latest ;;
    200) ;;
    *) echo "Registry returned HTTP $code" >&2; exit 1 ;;
  esac
fi

wait_for_registry() {
  local ref=$1 code actual attempt
  for ((attempt=1; attempt<=60; attempt++)); do
    code=$(curl -sS --max-time 20 --retry 2 -o "$tmp/metadata" -w '%{http_code}' "$registry/bjbuoy/$ref") || return 1
    case "$code" in
      200)
        actual=$(node -e 'const fs=require("node:fs");console.log(JSON.parse(fs.readFileSync(process.argv[1])).dist.integrity)' "$tmp/metadata") || return 1
        if [[ "$actual" != "$integrity" ]]; then
          echo "Registry integrity mismatch for bjbuoy@$ref" >&2
          return 1
        fi
        return 0 ;;
      404) ;;
      *) echo "Registry returned HTTP $code for bjbuoy@$ref" >&2; return 1 ;;
    esac
    if [[ "$attempt" == 1 ]]; then echo "Waiting for npm to expose bjbuoy@$ref..."; fi
    if [[ "$attempt" != 60 ]]; then sleep 10; fi
  done
  echo "Package metadata is still unavailable. Resume later with bash scripts/release.sh --resume-publish." >&2
  return 1
}
wait_for_registry "$version"
wait_for_registry latest
(cd "$tmp"; test "$(npm_config_cache="$tmp/public-cache" npm_config_registry="$registry" npx --yes bjbuoy version)" = "$version")
if ! gh api "repos/$repo/pages" >/dev/null 2>&1; then
  gh api --method POST "repos/$repo/pages" -f build_type=workflow >/dev/null
fi
test "$(gh api "repos/$repo/pages" --jq .build_type)" = workflow
previous=$(gh run list -R "$repo" --workflow pages.yml --commit "$sha" --event workflow_dispatch --json databaseId --jq '.[0].databaseId // empty')
gh workflow run pages.yml -R "$repo" --ref main
wait_for_run pages.yml workflow_dispatch "$previous"
url=$(gh api "repos/$repo/pages" --jq .html_url)
curl --fail --retry 5 --retry-all-errors --silent --show-error --location "$url" -o "$tmp/live.html"
grep -Fq "npx bjbuoy@$version scan ." "$tmp/live.html"
echo "Public Buoy website verified at $url"
