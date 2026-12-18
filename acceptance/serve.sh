#!/bin/sh
# Build a committed revision from a clean checkout and start it under the spec's limits.
# usage: [STAGE_DIR=stage-2] serve.sh <revision> <workdir under band-work/checks> [port]
set -e
repo=$(cd "$(dirname "$0")/.." && pwd)
rev=$1; work=$2; port=${3:-18080}; dir=${STAGE_DIR:-stage-1}
case $dir in stage-1) name="r2-verifier-$rev";; *) name="r2-verifier-$rev-$dir";; esac
mkdir -p "$work"
[ -d "$work/repo" ] || git clone -q "$repo" "$work/repo"
git -C "$work/repo" -c advice.detachedHead=false checkout -q "$rev"
docker build --no-cache -q -t "$name" "$work/repo/$dir"
docker run -d --name "$name" --cpus 2 --memory 3g -e PORT=8099 -p "127.0.0.1:$port:8099" "$name"
start=$(date +%s)
until curl -fsS "http://127.0.0.1:$port/health" >/dev/null 2>&1; do
  [ $(($(date +%s) - start)) -lt 60 ] || { echo "not healthy in 60s"; exit 1; }
  sleep 0.2
done
echo "healthy after $(($(date +%s) - start))s, container $name"
