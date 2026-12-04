#!/usr/bin/env bash
# Release check for Stanch. Run from anywhere. Exits non-zero on the first failing step.
set -u
cd "$(dirname "$0")/.."
fail=0
step() { printf '\n== %s\n' "$1"; }
bad() { echo "FAIL: $1"; fail=1; }
files() { git ls-files -co --exclude-standard | grep -v -e '^test/' -e '^dist/' ; }

step "dist is current"
npm run build >/tmp/stanch-rc-build.log 2>&1 || { tail -20 /tmp/stanch-rc-build.log; bad "build"; }
if [ -n "$(git status --porcelain dist/)" ]; then git status --short dist/; bad "dist/ differs from the committed build (run npm run build and commit)"; else echo ok; fi

step "tests"
npm test >/tmp/stanch-rc-tests.log 2>&1 && grep -E '^# (tests|pass|fail)' /tmp/stanch-rc-tests.log || { tail -20 /tmp/stanch-rc-tests.log; bad "tests"; }

step "timing tests"
npm run -s test:timing >/tmp/stanch-rc-timing.log 2>&1 && grep -E '^# (tests|pass|fail)' /tmp/stanch-rc-timing.log || { tail -20 /tmp/stanch-rc-timing.log; bad "timing tests"; }

step "plugin validate"
claude plugin validate . || bad "claude plugin validate"

step "private names"
# The names live outside the repo so the list itself is never published.
NAMES_FILE="${STANCH_PRIVATE_NAMES:-$HOME/.config/stanch/private-names}"
if [ ! -s "$NAMES_FILE" ]; then echo "skipped, no names file at $NAMES_FILE"
elif git ls-files -co --exclude-standard | xargs grep -n -i -w -F -f "$NAMES_FILE" 2>/dev/null; then bad "private name found"
else echo ok; fi

step "gitleaks"
GL="$HOME/work/scratch-release/gl/gitleaks"
if [ -x "$GL" ]; then "$GL" detect --source . --config .gitleaks.toml --no-banner --redact || bad "gitleaks"; else echo "skipped, gitleaks not found at $GL"; fi

step "real-looking secrets (test/ holds planted fakes and is skipped here and in gitleaks)"
PAT='(sk_live_[0-9A-Za-z]{16,}|rk_live_[0-9A-Za-z]{16,}|whsec_[0-9A-Za-z]{16,}|sb_secret_[0-9A-Za-z_-]{16,}|sk-ant-[0-9A-Za-z_-]{20,}|sk-[0-9A-Za-z]{32,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----|eyJ[0-9A-Za-z_-]{20,}\.eyJ[0-9A-Za-z_-]{20,}\.[0-9A-Za-z_-]{10,})'
if files | grep -v '^scripts/release-check.sh$' | xargs grep -n -E "$PAT" 2>/dev/null; then bad "secret-looking text (check it is a fake)"; else echo ok; fi

echo
[ "$fail" = 0 ] && echo "release check passed" || { echo "release check FAILED"; exit 1; }
