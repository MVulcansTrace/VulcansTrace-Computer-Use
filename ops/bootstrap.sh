#!/usr/bin/env bash
# bootstrap.sh
#
# Reproduces the pinned host baseline on a fresh Ubuntu 26.04 LTS
# (resolute) installation. The pin manifest is the canonical source of
# truth; this script applies it.
#
# Usage:
#   sudo ./ops/bootstrap.sh      # or ./ops/bootstrap.sh as the checkout's
#                                # owner; apt-get then runs through sudo
#
# Idempotent — re-running on a configured host is a no-op.
# Tested on: Ubuntu 26.04 LTS (resolute).
#
# Only the apt stage runs as root. Everything written into the checkout
# (.venv, build/, the native helpers, ops/pinned_baseline.json) is
# written as the checkout's owner, also under sudo.
#
# Two results are reported separately at the end: whether the checkout
# was provisioned, and whether the host is the pinned baseline.
#
# Exit status:
#   0   provisioned, and the host matches the pin manifest
#   2   pin manifest missing
#   3   python3 missing after the apt stage
#   4   not an Ubuntu host
#   5   a required native custody helper was not built
#   6   apt stage failed (nothing after it ran)
#   7   venv / pip stage failed
#   8   GI / AT-SPI bindings not importable from the venv
#   9   the checkout's owner cannot be resolved (root run only)
#   10  provisioned, but the host differs from the pin manifest
#   11  provisioned, but the pin probe did not produce a verdict
#

set -euo pipefail

# ---- Pin manifest (the canonical source) ---------------------------
PIN_MANIFEST="$(dirname "$0")/pin-manifest.yaml"

if [[ ! -f "$PIN_MANIFEST" ]]; then
  echo "error: pin manifest not found at $PIN_MANIFEST" >&2
  exit 2
fi

# Read the manifest version. We use python3, which the apt stage
# installs with python3-yaml, and avoid a dependency on yq. It is not
# called before that stage: a minimal Ubuntu image ships no python3.
read_manifest_field() {
  python3 -c "
import sys, yaml
with open('$PIN_MANIFEST') as f:
    d = yaml.safe_load(f)
for k in '$1'.split('.'):
    d = d[k]
print(d)
"
}

# ---- Sanity check the distro ----------------------------------------
if [[ ! -f /etc/os-release ]]; then
  echo "error: /etc/os-release not found; this script is Ubuntu-only" >&2
  exit 4
fi

# shellcheck disable=SC1091
. /etc/os-release
if [[ "$VERSION_CODENAME" != "resolute" ]]; then
  echo "warning: detected codename '$VERSION_CODENAME', expected 'resolute'" >&2
  echo "warning: continuing anyway — the pin manifest was captured on resolute" >&2
fi

# ---- Who the checkout belongs to -------------------------------------
# Under `sudo ./ops/bootstrap.sh` the venv, build/ and the helper would
# be root's inside the user's checkout: loadable, but the user could not
# rebuild the helper or pip install afterwards. The stages after apt
# therefore run as the checkout's owner.
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OWNER_UID="$(stat -c '%u' "$ROOT_DIR")"
OWNER_GID="$(stat -c '%g' "$ROOT_DIR")"

if [[ "$EUID" -eq 0 && "$OWNER_UID" -ne 0 ]]; then
  OWNER_ENTRY="$(getent passwd "$OWNER_UID" || true)"
  OWNER_NAME="$(cut -d: -f1 <<<"$OWNER_ENTRY")"
  OWNER_HOME="$(cut -d: -f6 <<<"$OWNER_ENTRY")"
  if [[ -z "$OWNER_NAME" || -z "$OWNER_HOME" ]]; then
    echo "error: $ROOT_DIR is owned by uid $OWNER_UID, which has no passwd entry; cannot provision it as its owner" >&2
    exit 9
  fi
  echo "==> running as root: apt as root, everything in $ROOT_DIR as its owner $OWNER_NAME (uid $OWNER_UID)"
  as_owner() {
    setpriv --reuid="$OWNER_UID" --regid="$OWNER_GID" --init-groups \
      env HOME="$OWNER_HOME" USER="$OWNER_NAME" LOGNAME="$OWNER_NAME" "$@"
  }
else
  as_owner() { "$@"; }
fi

# ---- Pin apt and refresh --------------------------------------------
apt_failed() {
  echo "error: apt-get $1 failed (exit $2); no venv was created and nothing after the apt stage ran" >&2
  exit 6
}

if [[ -w /etc/apt/sources.list.d ]]; then
  echo "==> apt-get update"
  apt-get update || apt_failed update $?
else
  echo "==> apt-get update (sudo)"
  sudo apt-get update || apt_failed update $?
fi

# ---- Install system packages ---------------------------------------
# Names only — versions are handled by Ubuntu's pinned repos for a
# given release. The pin manifest records the versions we expect; the
# probe (ops/check_pinned_baseline.py) verifies the host matches.
#
# python3-yaml ships here so ``read_manifest_field`` (which parses
# pin-manifest.yaml) works once installation completes.
#
# Every name is a package pinned in ops/pin-manifest.yaml, and every
# pinned package is named here. xset and xrandr are programs of
# x11-xserver-utils, not packages: apt-get refuses the whole
# transaction on a name it cannot locate.
PACKAGES=(
  # X11 client libs
  libx11-6 libx11-data libx11-xcb1
  libxcb1 libxcb-composite0 libxcb-cursor0 libxcb-damage0 libxcb-dri3-0
  libxcb-glx0 libxcb-icccm4 libxcb-image0 libxcb-keysyms1 libxcb-present0
  libxcb-randr0 libxcb-render-util0 libxcb-render0 libxcb-res0 libxcb-shape0
  libxcb-shm0 libxcb-sync1 libxcb-util1 libxcb-xfixes0 libxcb-xinerama0
  libxcb-xinput0 libxcb-xkb1 libxcb-xv0
  libxext6 libxfixes3 libxi6 libxinerama1 libxdamage1 libxrandr2 libxrender1
  libxshmfence1 libxss1 libxtst6 libxcursor1 libxxf86vm1 libxfont2
  libxau6 libxdmcp6 libxkbcommon0 libxkbcommon-x11-0

  # Driver-side tools
  xvfb x11-common xserver-common x11-apps x11-utils x11-xkb-utils
  x11-xserver-utils xdotool xclip imagemagick

  # AT-SPI bridge target
  at-spi2-core at-spi2-common libatspi2.0-0t64 python3-pyatspi

  # D-Bus
  dbus dbus-bin dbus-daemon dbus-session-bus-common dbus-system-bus-common
  dbus-user-session dbus-x11

  # GLib / GTK / fonts
  libglib2.0-0t64 libglib2.0-bin libgdk-pixbuf-2.0-0
  libfontconfig1 fontconfig fontconfig-config libfreetype6
  libharfbuzz0b libharfbuzz-icu0 libharfbuzz-gobject0 libpng16-16t64

  # Drivers (rendering)
  libegl1 libgles2 libgl1 libglx0 libglvnd0
  libdrm2 libdrm-amdgpu1 libdrm-intel1
  libegl-mesa0 libglx-mesa0 libgl1-mesa-dri mesa-libgallium libvulkan1

  # Wayland / portal
  libwayland-client0 libwayland-cursor0 libwayland-egl1 libwayland-server0
  xdg-desktop-portal xdg-desktop-portal-gtk xdg-desktop-portal-gnome

  # Systemd
  libsystemd0 libsystemd-shared udev

  # Build chain
  build-essential gcc-15 g++-15 libc6-dev zlib1g-dev libffi-dev libexpat1-dev

  # Toolchain
  git curl wget ca-certificates gnupg apt apt-transport-https sudo

  # Python (system)
  python3.14 python3.14-dev python3.14-gdbm python3.14-minimal
  python3-dev python3 python3-dbus python3-gi gir1.2-gtk-4.0 python3-gi-cairo python3-cairo
  python3-venv python3.14-venv python3-yaml

  # .NET 10 (via apt — Microsoft feed)
  dotnet-sdk-10.0 dotnet-runtime-10.0 aspnetcore-runtime-10.0
  dotnet-host-10.0 dotnet-hostfxr-10.0
)

if [[ -w /var/cache/apt/archives ]]; then
  echo "==> apt-get install (${#PACKAGES[@]} packages)"
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${PACKAGES[@]}" || apt_failed install $?
else
  echo "==> apt-get install (sudo, ${#PACKAGES[@]} packages)"
  DEBIAN_FRONTEND=noninteractive sudo apt-get install -y --no-install-recommends "${PACKAGES[@]}" || apt_failed install $?
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "error: python3 not installed after the apt stage; cannot parse pin manifest" >&2
  exit 3
fi

# ---- Manifest identity ---------------------------------------------
# Parse the manifest after python3-yaml is installed; the manifest ID
# was previously echoed before apt installation, which could not parse
# the YAML without python3-yaml present.
MANIFEST_ID="$(read_manifest_field manifest_id)"
echo "==> bootstrap.sh applying pin manifest: $MANIFEST_ID"

# ---- Python venv + pip deps -----------------------------------------
# The AT-SPI bindings (gi, the Atspi typelib, pyatspi) exist only as the
# system packages installed above (python3-gi, python3-pyatspi); PyPI has
# no pyatspi and a PyGObject built from source would be a second copy of
# a pinned package. The venv is therefore created with access to the
# system site-packages. Its own site-packages still come first, so the
# exact versions of requirements.txt are what the venv imports.
VENV_DIR="$ROOT_DIR/.venv"

venv_failed() {
  echo "error: $1 failed (exit $2); the checkout is not provisioned" >&2
  exit 7
}

echo "==> creating venv at $VENV_DIR (--system-site-packages)"
as_owner python3 -m venv --system-site-packages "$VENV_DIR" || venv_failed "python3 -m venv" $?

# setuptools is setup.py's build requirement (pyproject.toml,
# [build-system] requires); a venv does not ship it.
echo "==> pip install --upgrade pip wheel 'setuptools>=70.1'"
as_owner "$VENV_DIR/bin/pip" install --upgrade pip wheel "setuptools>=70.1" || venv_failed "pip install of the build tooling" $?

if [[ -f "$ROOT_DIR/requirements.txt" ]]; then
  echo "==> pip install -r requirements.txt"
  as_owner "$VENV_DIR/bin/pip" install -r "$ROOT_DIR/requirements.txt" || venv_failed "pip install -r requirements.txt" $?
fi

# ---- GI / AT-SPI bindings in the venv -------------------------------
# The Linux backend, the accessibility worker and the test pyramid's
# second wave import these from .venv/bin/python. A venv without them
# collects no AT-SPI test, so it is an error here, not a later skip.
echo "==> verifying GI / AT-SPI bindings from $VENV_DIR/bin/python"
if ! as_owner "$VENV_DIR/bin/python" -c '
import gi
gi.require_version("Atspi", "2.0")
from gi.repository import Atspi
import pyatspi
print("gi", gi.__version__, "from", gi.__file__)
print("pyatspi from", pyatspi.__file__)
'; then
  echo "error: gi / Atspi 2.0 / pyatspi are not importable from $VENV_DIR/bin/python; python3-gi and python3-pyatspi provide them for the system python3 the venv must be made from" >&2
  exit 8
fi

# Both native libraries are built in place. Neither guarded operation has
# a Python-only fallback when its library is missing.
NATIVE_HELPERS=(src/backends/linux/_xdisplay_custody.so src/workers/_evidence_guard.so)

echo "==> building Linux custody and evidence guards (setup.py build_ext --inplace)"
if ! (cd "$ROOT_DIR" && as_owner "$VENV_DIR/bin/python" setup.py build_ext --inplace); then
  echo "error: setup.py build_ext --inplace failed; expected ${NATIVE_HELPERS[*]}" >&2
  exit 5
fi
for helper in "${NATIVE_HELPERS[@]}"; do
  if [[ ! -f "$ROOT_DIR/$helper" ]]; then
    echo "error: setup.py build_ext --inplace reported success but left no $helper" >&2
    exit 5
  fi
done

# ---- Verify the host matches the manifest ---------------------------
# Provisioning is finished here. Whether this host is the pinned
# baseline is a second question with its own answer: a host that has
# drifted from the manifest is provisioned and noncompliant, and a
# probe that produced no verdict is neither compliant nor drifted.
echo "==> provisioning complete: system packages, venv with GI/AT-SPI bindings, custody and evidence guards"
echo "==> verifying host against pin manifest"
PROBE_STATUS=0
PROBE_JSON="$(as_owner "$VENV_DIR/bin/python" "$ROOT_DIR/ops/check_pinned_baseline.py")" || PROBE_STATUS=$?
printf '%s\n' "$PROBE_JSON"

BASELINE="$(PROBE_JSON="$PROBE_JSON" "$VENV_DIR/bin/python" -c '
import json, os
try:
    report = json.loads(os.environ["PROBE_JSON"])
    all_ok = report["all_ok"]
    failed = [r["name"] for r in report["results"] if not r["ok"]]
    rows = len(report["drift"])
except Exception:
    print("unverified")
else:
    if all_ok is True:
        print("compliant")
    elif all_ok is False:
        print("noncompliant", "failed probes: " + ", ".join(failed) + "; drift rows: " + str(rows))
    else:
        print("unverified")
' || echo unverified)"

case "$BASELINE" in
  compliant)
    if [[ "$PROBE_STATUS" -eq 0 ]]; then
      echo "==> baseline compliance: COMPLIANT with $MANIFEST_ID"
      echo "==> bootstrap complete"
      echo "==> next: run tests/ops/test_pinned_baseline.py"
      exit 0
    fi
    ;;
  noncompliant\ *)
    echo "==> baseline compliance: NONCOMPLIANT with $MANIFEST_ID (${BASELINE#noncompliant })" >&2
    echo "==> bootstrap finished: the checkout is provisioned; this host is not the pinned baseline (exit 10)" >&2
    exit 10
    ;;
esac
echo "==> baseline compliance: NOT VERIFIED - ops/check_pinned_baseline.py exited $PROBE_STATUS without a usable verdict" >&2
echo "==> bootstrap finished: the checkout is provisioned; baseline compliance is unknown (exit 11)" >&2
exit 11
