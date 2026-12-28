#!/usr/bin/env bash
# One observer run: releases -> keys -> signatures -> cycle record -> commit (-> push when configured).
#
# The container is stateless: the ledger is cloned into the mounted working directory when it is not
# already a repository, secrets arrive as environment variables or mounted files and are only passed
# on to the scripts when present. Every step logs to $LOG_DIR/<step>.log; the cycle record collects
# the errors from those logs. Exit status is non-zero when any step failed, but the cycle record and
# the commit are still produced: a run that failed is also a fact worth recording.
#
# Environment:
#   LEDGER                  working directory holding the ledger clone       (default /ledger)
#   LEDGER_GIT_URL          SSH/HTTPS URL used to clone when LEDGER is empty  (optional)
#   CHANNELS                space-separated channels or patterns (glob, resolved against the
#                           official channel list on every run)                (default "stable-5.* eus-5.*")
#   ARCHS                   space-separated architectures to observe          (default amd64 arm64 s390x ppc64le)
#   PULL_SECRET_FILE        mounted pull secret file                          (optional)
#   LOG_DIR                 where the step logs go                            (default /tmp/observer-logs)
#   OBSERVER_VERSION        version recorded in the cycle                     (default: unknown)
#   GIT_USER_NAME/EMAIL     commit identity                                   (default: observer)
#   SKIP_PUSH=1             commit without pushing                            (default: push)
#   GITHUB_TOKEN            token used for the HTTPS push                     (optional; overrides the App)
#   GITHUB_APP_ID, GITHUB_APP_INSTALLATION_ID, GITHUB_APP_PRIVATE_KEY_FILE
#                           GitHub App: a one-hour installation token is obtained per run and the
#                           commit identity becomes the App's bot (name + noreply email)  (optional)
#   SSH_SIGNING_KEY_FILE    private key to sign commits (optional; publish its public key)
set -euo pipefail

LEDGER="${LEDGER:-/ledger}"
CHANNELS="${CHANNELS:-stable-5.* eus-5.*}"
ARCHS="${ARCHS:-amd64 arm64 s390x ppc64le}"
LOG_DIR="${LOG_DIR:-/tmp/observer-logs}"
OBSERVER_VERSION="${OBSERVER_VERSION:-unknown}"
PYTHON="${PYTHON:-python3}"
SKIP_PUSH="${SKIP_PUSH:-0}"

cd "$(dirname "$0")"
mkdir -p "$LOG_DIR" "$LEDGER"

# --- GitHub App (optional): one-hour installation token and the bot's commit identity, kept in memory only ---
if [ -z "${GITHUB_TOKEN:-}" ] && [ -n "${GITHUB_APP_ID:-}" ]; then
  GITHUB_TOKEN="$("$PYTHON" scripts/00_app_token.py)"
  export GITHUB_TOKEN
  if [ -z "${GIT_USER_NAME:-}" ] || [ -z "${GIT_USER_EMAIL:-}" ]; then
    identity="$("$PYTHON" scripts/00_app_token.py --identity)"
    GIT_USER_NAME="$(printf '%s\n' "$identity" | sed -n 1p)"
    GIT_USER_EMAIL="$(printf '%s\n' "$identity" | sed -n 2p)"
  fi
fi

# --- ledger: clone when the mounted directory is not a repository, otherwise fast-forward ---
if [ ! -d "$LEDGER/.git" ]; then
  [ -n "${LEDGER_GIT_URL:-}" ] || { echo "error: $LEDGER is not a git repository and LEDGER_GIT_URL is not set" >&2; exit 2; }
  git clone --quiet "$LEDGER_GIT_URL" "$LEDGER"
fi
git -C "$LEDGER" pull --ff-only --quiet || true
git -C "$LEDGER" config user.name "${GIT_USER_NAME:-openshift-5-ledger-observer}"
git -C "$LEDGER" config user.email "${GIT_USER_EMAIL:-observer@localhost}"
if [ -n "${SSH_SIGNING_KEY_FILE:-}" ]; then
  git -C "$LEDGER" config gpg.format ssh
  git -C "$LEDGER" config user.signingkey "$SSH_SIGNING_KEY_FILE"
  git -C "$LEDGER" config commit.gpgsign true
fi

# --- channels: patterns are resolved against the official list on every run ---
resolved="$("$PYTHON" scripts/00_channels.py $CHANNELS)" || { echo "error: could not resolve channels: $CHANNELS" >&2; exit 2; }
echo "channels: $resolved"
channel_args=(); for c in $resolved; do channel_args+=(--channel "$c"); done
arch_args=(); for a in $ARCHS; do arch_args+=(--arch "$a"); done
pull_args=(); [ -n "${PULL_SECRET_FILE:-}" ] && pull_args=(--pull-secret "$PULL_SECRET_FILE")
ledger_args=(--ledger "$LEDGER")

# --- steps: each logs to its own file; failures are recorded, not aborted ---
started_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
status=0
step() {  # step <name> <args...>
  local name="$1"; shift
  if "$PYTHON" "scripts/$name.py" "$@" >"$LOG_DIR/$name.log" 2>&1; then
    echo "ok   $name: $(tail -n 1 "$LOG_DIR/$name.log")"
  else
    status=1
    echo "FAIL $name: $(grep -m1 '^error:' "$LOG_DIR/$name.log" || tail -n 1 "$LOG_DIR/$name.log")"
  fi
}
newest_channel="$(printf '%s\n' "$resolved" | tr ' ' '\n' | tail -n 1)"
step 01_releases   "${ledger_args[@]}" "${channel_args[@]}" "${arch_args[@]}" "${pull_args[@]}"
step 02_keys       "${ledger_args[@]}" --channel "$newest_channel" "${pull_args[@]}"  # keys are global: newest channel
step 03_signatures "${ledger_args[@]}" "${pull_args[@]}"
step 04_cycle      "${ledger_args[@]}" --started-at "$started_at" --log-dir "$LOG_DIR" \
                   --observer-version "$OBSERVER_VERSION" "${channel_args[@]}" "${arch_args[@]}"

# --- commit (and push) everything the run produced, the cycle record included ---
cd "$LEDGER"
git add -A
if git diff --cached --quiet; then
  echo "nothing to commit"
else
  message="$("$PYTHON" - "$started_at" <<'PY'
import glob, json, sys
started = sys.argv[1]
files = sorted(glob.glob("cycles/*/*/*/*.json"))
cycle = json.load(open(files[-1])) if files else {}
added = cycle.get("added", {})
parts = [f"{len(v)} {k}" for k, v in added.items() if v]
alerts = len(cycle.get("alerts", []))
head = f"Cycle {started}: " + (", ".join(parts) + " added" if parts else "no new records")
print(head + (f"; {alerts} alert(s)" if alerts else ""))
PY
)"
  git commit --quiet -m "$message"
  echo "committed: $message"
  if [ "$SKIP_PUSH" != "1" ]; then
    remote="$(git remote get-url origin)"
    if [ -n "${GITHUB_TOKEN:-}" ] && [[ "$remote" == https://* ]]; then
      push_url="${remote#https://}"
      git push --quiet "https://x-access-token:${GITHUB_TOKEN}@${push_url}" HEAD:main
    else
      git push --quiet origin HEAD:main
    fi
    echo "pushed"
  fi
fi
exit "$status"
