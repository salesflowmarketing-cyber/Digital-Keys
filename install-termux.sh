#!/data/data/com.termux/files/usr/bin/bash
# Digital Keys — install the CLI + broker inside Termux (Android).
#
# The Android app is the Autofill front-end. The vault, the crypto and the
# broker are the same Python code that runs on Fedora, so this is the other
# half of the phone setup: it gives the app something to talk to on
# 127.0.0.1.
#
#   bash install-termux.sh
#
# Then:
#   dk init
#   dk add --label "GitHub" --provider github --kind api_key --category dev --secret "ghp_..."
#   dk serve --control-transport tcp      # note the control port it prints
#   dk connect                            # broker URL + control token for the app
#
set -euo pipefail

say() { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31mFAIL:\033[0m %s\n' "$*" >&2; exit 1; }

[ -d /data/data/com.termux ] || die "this script is for Termux on Android"
command -v pkg >/dev/null || die "pkg not found — is this Termux?"
cd "$(dirname "$0")"

say "installing system packages"
# python-cryptography is a Termux package (prebuilt); argon2-cffi has no
# Termux package and compiles through cffi, which needs clang + libffi.
pkg update -y >/dev/null 2>&1 || warn "pkg update failed — continuing with what is installed"
pkg install -y python python-cryptography clang libffi binutils openssl pkg-config \
  || die "pkg install failed"

say "installing Digital Keys (no [gui] extra — there is no Tk on Android)"
python -m pip install --upgrade pip >/dev/null 2>&1 || true
python -m pip install -e . || python -m pip install --break-system-packages -e . \
  || die "pip install failed — try: pkg install binutils && pip install argon2-cffi"

command -v dk >/dev/null || die "dk is not on PATH after install"

say "installed: $(command -v dk)"
python -c "import digital_keys, argon2, cryptography; print('  crypto ok:', digital_keys.__name__)"

cat <<'NEXT'

Next:
  1. dk init                      # create the vault (~/.local/share/digital-keys/vault.json)
  2. dk add --label "GitHub" --provider github --kind api_key --category dev --secret "ghp_..."
  3. dk serve --control-transport tcp     # control port defaults to 8788
  4. dk connect                   # in a second Termux session: URL + control token
  5. Paste both into the Digital Keys app, then wrap the passphrase with your fingerprint.

The vault passphrase is never stored in the clear. Set it once per `dk` command
with:  export DIGITAL_KEYS_PASSPHRASE='...'   (or the CLI prompts for it).
NEXT
