#!/bin/bash
# Desktop session as vtcu-desk under vtcu-desktop.service (T3 population).
set -x
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export XDG_RUNTIME_DIR=/tmp/vtcu-desk-runtime
mkdir -p "$XDG_RUNTIME_DIR"; chmod 700 "$XDG_RUNTIME_DIR"
SHARE=/var/lib/vtcu-share
mkdir -p "$SHARE"
umask 000
# The a11y bus listen address is fixed in /etc/vtcu/a11y-bus.conf (guid optional);
# do not depend on dbus-daemon --print-address (stdio-buffered to a file).
A11Y="unix:path=$SHARE/a11y-bus.sock"
rm -f "$SHARE/a11y-bus.sock" /tmp/.X11-unix/X99

# --- Xvfb with cookie auth (the cookie is the X grant) ---
# The cookie is new at every start, so the server started below accepts none handed out before. Its file is
# created 0600, then given the group vtcu-x11, then opened to that group: it is never readable by others,
# not even between the steps. The cookie reaches xauth on stdin with tracing off, so it is in no argv and
# no journal line. Anything short of one cookie in a vtcu-desk:vtcu-x11 0640 file ends the session before
# a server exists; a server that does not admit that cookie, or admits a client with none, ends it too.
refuse() { echo "DESKTOP_REFUSED $*" >&2; exit 1; }
{ set +x; } 2>/dev/null
rm -f "$SHARE/Xauthority"
( umask 077; : >"$SHARE/Xauthority"
  printf 'add :99 MIT-MAGIC-COOKIE-1 %s\n' "$(mcookie)" | xauth -q -f "$SHARE/Xauthority" source - )
[ "$(xauth -f "$SHARE/Xauthority" list | grep -c ':99  MIT-MAGIC-COOKIE-1  [0-9a-f]\{32\}$')" = 1 ] \
  || refuse "the X11 credential does not hold exactly one cookie for :99"
set -x
chgrp vtcu-x11 "$SHARE/Xauthority" && chmod 0640 "$SHARE/Xauthority"
[ "$(stat -c '%U:%G %a %F' "$SHARE/Xauthority")" = "vtcu-desk:vtcu-x11 640 regular file" ] \
  || refuse "the X11 credential is not a vtcu-desk:vtcu-x11 0640 file"
Xvfb :99 -auth "$SHARE/Xauthority" -nolisten tcp -displayfd 3 3>"$SHARE/xvfb-displayfd" &
XVFB=$!
for i in $(seq 1 100); do [ -e /tmp/.X11-unix/X99 ] && break; sleep 0.1; done
export DISPLAY=:99
export XAUTHORITY="$SHARE/Xauthority"
for i in $(seq 1 100); do xdpyinfo >/dev/null 2>&1 && break; sleep 0.1; done
xdpyinfo >/dev/null 2>&1 || { kill "$XVFB"; refuse "the X server does not admit its own credential"; }
if XAUTHORITY=/dev/null xdpyinfo >/dev/null 2>&1; then
  kill "$XVFB"; refuse "the X server admits a client that presents no credential"
fi

# --- a11y bus with cross-UID policy (vtcu granted, others default-deny) ---
dbus-daemon --config-file=/etc/vtcu/a11y-bus.conf --nofork --print-address=1 \
  >"$SHARE/a11y-address" 2>"$SHARE/a11y-err" &
for i in $(seq 1 100); do [ -S "$SHARE/a11y-bus.sock" ] && break; sleep 0.1; done
chmod 0666 "$SHARE/a11y-bus.sock" 2>/dev/null
export AT_SPI_BUS="$A11Y"
export DBUS_SESSION_BUS_ADDRESS="$A11Y"
echo "a11y address: $A11Y"

# --- org.a11y.Bus discovery provider on the a11y bus (for registryd + atk-bridge) ---
python3 /usr/local/bin/vtcu-a11y-bus-provider.py &
sleep 1

# --- AT-SPI registry on the a11y bus ---
REG=$(ls /usr/libexec/at-spi2-registryd /usr/lib/at-spi2-core/at-spi2-registryd 2>/dev/null | head -1)
echo "registryd: $REG"
"$REG" &
sleep 1

# --- the target application (GTK, registers with AT-SPI) ---
python3 /usr/local/bin/vtcu-app.py &
sleep 2
echo "DESKTOP_READY display=:99 share=$SHARE"
sleep infinity
