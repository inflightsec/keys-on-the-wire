#!/usr/bin/env bash
# Re-compile both lockfiles into tempfiles with the 7-day supply-chain cooldown
# and diff against committed. Mirrors the verify-lockfile CI job so drift gets
# caught locally before it ever hits a PR.
#
# Requires uv on PATH. If uv is missing, exits 0 with a warning rather than
# blocking the commit — the CI job is the enforcement gate. This script is the
# fast-feedback loop for operators who have uv installed.
set -euo pipefail

if ! command -v uv >/dev/null 2>&1; then
    echo "uv not on PATH — skipping lockfile drift check (CI will catch it)."
    echo "Install: curl -LsSf https://astral.sh/uv/install.sh | sh"
    exit 0
fi

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

# Cutoff comes from the LOCKFILE, not from the clock. This check used to
# recompute "now minus 7 days" on every run, which made a lockfile that was
# correct when committed rot as its dependencies aged past a sliding window:
# the job failed five times with no code change, and cost most of the 1.2.0
# release. The cooldown is a property of the RESOLUTION, so it belongs where
# the resolution happens (scripts/regen-lockfiles.sh), and this check's job is
# only to prove pyproject.toml and the lockfiles still agree.
#
# uv records the exact cutoff in each lockfile header, so re-compiling with
# that same cutoff is deterministic: it drifts when pyproject.toml changes,
# and never merely because time passed.
CUTOFF=""
for lock in requirements.lock requirements-dev.lock; do
    c=$(grep -oE -- '--exclude-newer [0-9T:Z-]+' "$lock" | head -1 | awk '{print $2}')
    if [ -z "$c" ]; then
        echo "FAIL: $lock records no --exclude-newer cutoff in its header."
        echo "Regenerate it: bash scripts/regen-lockfiles.sh"
        exit 1
    fi
    if [ -n "$CUTOFF" ] && [ "$c" != "$CUTOFF" ]; then
        echo "FAIL: the two lockfiles record different cutoffs ($CUTOFF vs $c)."
        echo "They must be generated together: bash scripts/regen-lockfiles.sh"
        exit 1
    fi
    CUTOFF="$c"
done
echo "Recorded cooldown cutoff: $CUTOFF"

# The security property still has to hold: whoever generated these locks must
# not have resolved against packages younger than the cooldown. A recorded
# cutoff only ever gets older as time passes, so this rejects a cheated or
# future-dated cutoff without ever failing just because days went by.
NEWEST_ALLOWED=$(python3 -c 'from datetime import datetime, timedelta, timezone; print((datetime.now(timezone.utc) - timedelta(days=7)).strftime("%Y-%m-%dT00:00:00Z"))')
if [ "$CUTOFF" \> "$NEWEST_ALLOWED" ]; then
    echo "FAIL: recorded cutoff $CUTOFF is newer than $NEWEST_ALLOWED,"
    echo "so these lockfiles were resolved inside the 7-day cooldown window."
    exit 1
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# Suppress stdout (each line of the resolved tree, noisy), but let stderr
# through — if uv fails, the operator needs to see the reason (e.g. older
# uv missing `--exclude-newer`, or a transient network error).
# --refresh: force a fresh PyPI metadata fetch. Without this, uv may use a
# stale metadata cache and produce a different resolution than regen-lockfiles.sh
# did seconds earlier (different cache state -> contradictory results). The
# 1-5s extra latency per check is worth deterministic resolution.
uv pip compile --universal --refresh --generate-hashes --exclude-newer "$CUTOFF" \
    pyproject.toml -o "$TMP/requirements.lock.fresh" >/dev/null
uv pip compile --universal --refresh --generate-hashes --exclude-newer "$CUTOFF" --extra dev \
    pyproject.toml -o "$TMP/requirements-dev.lock.fresh" >/dev/null

fail=0
for lock in requirements.lock requirements-dev.lock; do
    sed '/^#/d' "$lock" >"$TMP/${lock}.committed.stripped"
    sed '/^#/d' "$TMP/${lock}.fresh" >"$TMP/${lock}.fresh.stripped"
    if ! diff -q "$TMP/${lock}.committed.stripped" "$TMP/${lock}.fresh.stripped" >/dev/null; then
        echo "DRIFT in $lock:"
        diff -u "$TMP/${lock}.committed.stripped" "$TMP/${lock}.fresh.stripped" | head -50
        fail=1
    fi
done

if [ "$fail" -ne 0 ]; then
    # Emit to stdout (not stderr) so pre-commit shows the fix command next
    # to the failure. Pre-commit reorders stderr after subsequent hooks,
    # which buries the fix under unrelated output.
    cat <<EOF

Lockfile drift detected: pyproject.toml and the lockfile no longer agree.

This is now a REAL drift. The cutoff is read from the lockfile header, so this
check no longer fails merely because the 7-day window slid forward.

Fix:

  bash scripts/regen-lockfiles.sh   # regenerates and stages both locks
  git commit -m "chore(deps): refresh lockfiles for 7-day cooldown rollforward"

EOF
    exit 1
fi
echo "Lockfiles in sync."
