#!/bin/sh
# Runs every ProVerif model and compares its results with proverif/expected.txt,
# so a change to a model (or to ProVerif) that flips any result fails CI.
#
#   proverif/check.sh            check
#   proverif/check.sh --update   rewrite expected.txt after an intended change
#
# PROVERIF overrides the command, e.g. to run it in a container:
#   PROVERIF="docker run --rm -v $PWD/proverif:/w/proverif:ro -w /w IMAGE" proverif/check.sh
set -eu
cd "$(dirname "$0")/.."
PROVERIF="${PROVERIF:-proverif}"
out="$(mktemp)"
trap 'rm -f "$out"' EXIT

run() {
  name="$1"
  shift
  log="$(mktemp)"
  # shellcheck disable=SC2086 # PROVERIF may be a command with arguments.
  if ! $PROVERIF "$@" >"$log" 2>&1; then
    cat "$log"
    rm -f "$log"
    echo "proverif failed on $name" >&2
    exit 1
  fi
  echo "== $name" >>"$out"
  grep '^RESULT' "$log" >>"$out" || true
  rm -f "$log"
}

run outsider -lib proverif/room proverif/outsider.pv
run member -lib proverif/room proverif/member.pv
run password -lib proverif/room proverif/password.pv
run split proverif/split.pv

if [ "${1:-}" = "--update" ]; then
  cp "$out" proverif/expected.txt
  echo "wrote proverif/expected.txt ($(grep -c '^RESULT' "$out") results)"
  exit 0
fi
diff -u --strip-trailing-cr proverif/expected.txt "$out"
echo "all $(grep -c '^RESULT' "$out") ProVerif results match proverif/expected.txt"
