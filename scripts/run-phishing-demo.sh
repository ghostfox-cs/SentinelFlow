#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"
output=${1:-demo-output}
mkdir -p -- "$output"
staging=$(mktemp -d "$output/.phishing-demo.XXXXXXXX")
remote=""
cleanup() {
  if [[ -n "$remote" ]]; then
    docker compose exec -T app rm -f -- "$remote/investigation.json" "$remote/investigation.md" >/dev/null 2>&1 || true
    docker compose exec -T app rmdir -- "$remote" >/dev/null 2>&1 || true
  fi
  if [[ -d "$staging" ]]; then
    rm -f -- "$staging/investigation.json" "$staging/investigation.md" "$staging/verification.json"
    rmdir -- "$staging"
  fi
}
trap cleanup EXIT

export SENTINELFLOW_REVISION="${SENTINELFLOW_REVISION:-$(git rev-parse HEAD 2>/dev/null || true)}"
docker compose up --build --wait app
remote=$(docker compose exec -T app mktemp -d /tmp/sentinelflow-phishing-demo.XXXXXXXX)
docker compose exec -T app python -m sentinelflow.demo \
  --package-out "$remote/investigation.json" --report-out "$remote/investigation.md" > "$staging/verification.json"
for file in investigation.json investigation.md; do
  docker compose exec -T app cat -- "$remote/$file" > "$staging/$file"
done
name=${staging##*/}
destination="$output/${name#.}"
mv -- "$staging" "$destination"
snapshot=$(docker compose exec -T app python -c 'import json, sys; print(json.load(sys.stdin)["snapshot_id"])' < "$destination/verification.json")
printf 'Artifacts: %s\nAnalyst Console: http://%s/analyst?snapshot=%s\n' \
  "$destination" "$(docker compose port app 8000)" "$snapshot"
