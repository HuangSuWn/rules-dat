#!/usr/bin/env bash
set -Eeuo pipefail

workspace="${GITHUB_WORKSPACE:-$(git rev-parse --show-toplevel)}"
release_worktree="${RUNNER_TEMP:-/tmp}/release-worktree"
publish_honk="${PUBLISH_HONK:-false}"

if [ "$publish_honk" != "true" ] && [ "$publish_honk" != "false" ]; then
  echo "::error::PUBLISH_HONK must be true or false."
  exit 1
fi

git config user.name "github-actions[bot]"
git config user.email "41898282+github-actions[bot]@users.noreply.github.com"

if git ls-remote --exit-code --heads origin release >/dev/null 2>&1; then
  git fetch --depth=1 origin release
  git worktree add "$release_worktree" origin/release
else
  git worktree add --detach "$release_worktree" HEAD
  git -C "$release_worktree" switch --orphan release
  git -C "$release_worktree" clean -fdx
fi

mkdir -p "$release_worktree/sing-box"
find "$release_worktree/sing-box" -mindepth 1 -maxdepth 1 -exec rm -rf {} +
cp -a "$workspace/singbox/dist/." "$release_worktree/sing-box/"

if [ "$publish_honk" = "true" ]; then
  # Compare the final output (native, sing-box, or hybrid) before replacing
  # the last successfully published inventory on the release branch.
  python3 "$workspace/honk/scripts/check-build-diff.py" \
    --current "$workspace/honk/dist/BUILD.txt" \
    --baseline "$release_worktree/honk/BUILD.txt"

  mkdir -p "$release_worktree/honk"
  find "$release_worktree/honk" -mindepth 1 -maxdepth 1 -exec rm -rf {} +
  cp "$workspace/honk/dist/geosite.dat" \
     "$workspace/honk/dist/geosite.dat.sha256sum" \
     "$workspace/honk/dist/geoip.dat" \
     "$workspace/honk/dist/geoip.dat.sha256sum" \
     "$workspace/honk/dist/BUILD.txt" \
     "$release_worktree/honk/"

  # Record the latest successfully validated Honk build time.
  build_file="$release_worktree/honk/BUILD.txt"
  build_time="$(TZ=Asia/Shanghai date --iso-8601=seconds)"
  sed -i -e '/^built_at:/d' -e '/^built:/d' "$build_file"
  sed -i "1i built_at: $build_time" "$build_file"
  echo "Honk build metadata: built_at=$build_time"
fi

git -C "$release_worktree" add -A sing-box
if [ "$publish_honk" = "true" ]; then
  git -C "$release_worktree" add -A honk
fi

if git -C "$release_worktree" diff --cached --quiet; then
  echo "Published rule sets are already up to date."
  exit 0
fi

if [ "$publish_honk" = "true" ]; then
  build_time="$(TZ=Asia/Shanghai date '+%Y-%m-%d %H:%M:%S CST')"
  commit_message="chore(rules): publish sing-box and Honk ($build_time)"
else
  commit_message="chore(sing-box): publish rule sets"
fi
git -C "$release_worktree" commit -m "$commit_message"
git -C "$release_worktree" push origin HEAD:release
