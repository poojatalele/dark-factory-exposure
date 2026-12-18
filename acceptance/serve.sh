#!/bin/sh
# Build a committed revision from a clean checkout and start it under the spec's limits.
# usage: serve.sh <revision> <workdir under band-work/checks> [port]
set -e
repo=$(cd "$(dirname "$0")/.." && pwd)
rev=$1; work=$2; port=${3:-18080}
mkdir -p "$work"
git clone -q "$repo" "$work/repo"
git -C "$work/repo" -c advice.detachedHead=false checkout -q "$rev"
docker build --no-cache -q -t "r2-verifier-$rev" "$work/repo/stage-1"
docker run -d --name "r2-verifier-$rev" --cpus 2 --memory 3g -e PORT=8099 -p "127.0.0.1:$port:8099" "r2-verifier-$rev"
start=$(date +%s)
until curl -fsS "http://127.0.0.1:$port/health" >/dev/null 2>&1; do
  [ $(($(date +%s) - start)) -lt 60 ] || { echo "not healthy in 60s"; exit 1; }
  sleep 0.2
done
echo "healthy after $(($(date +%s) - start))s, container r2-verifier-$rev"
