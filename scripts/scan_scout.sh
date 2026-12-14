#!/usr/bin/env bash
set -euo pipefail

find data/raw/scanners/scout -type f -name "*.json" | sort | while IFS= read -r json_file; do
  base="$(basename "$json_file" .json)"
  prefix="${base%_run*}"
  clean="${prefix#library_}"
  repo="${clean%%_*}"
  tag="${clean#*_}"
  img_ref=""
  for cand in "$repo:$tag" "library/$repo:$tag" "docker.io/library/$repo:$tag"; do
    if docker image inspect "$cand" >/dev/null 2>&1; then
      img_ref="$cand"
      break
    fi
  done
  if [[ -z "$img_ref" ]]; then
    echo "Skipping (not found locally): $json_file (tried $repo:$tag)"
    continue
  fi
  echo "Running scout sarif on $img_ref -> $json_file"
  docker scout cves --format sarif "$img_ref" > "$json_file" 2>/dev/null || true
done
