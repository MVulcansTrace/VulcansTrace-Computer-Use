#!/bin/sh
# Host probe: inside a private `dbus-run-session`, does the accessibility
# stack start by itself and list a GTK window? Run from the repository root;
# it prints the AT-SPI applications and the window's tree.
Xvfb :97 -screen 0 1280x800x24 & XPID=$!
export DISPLAY=:97 GDK_BACKEND=x11
sleep 1
dbus-run-session -- sh -c '
  .venv/bin/python -c "
import gi, time, threading
gi.require_version(\"Gtk\", \"3.0\")
from gi.repository import Gtk
w = Gtk.Window(title=\"L6Probe\")
b = Gtk.Button(label=\"ProbeButton\")
w.add(b); w.show_all()
threading.Thread(target=lambda: (time.sleep(4), Gtk.main_quit()), daemon=True).start()
Gtk.main()
" & APPPID=$!
sleep 2
.venv/bin/python -c "
import gi
gi.require_version(\"Atspi\", \"2.0\")
from gi.repository import Atspi
d = Atspi.get_desktop(0)
n = d.get_child_count()
print(\"APPS:\", [(d.get_child_at_index(i).get_name(), d.get_child_at_index(i).get_role_name()) for i in range(n)])
if n:
    app = d.get_child_at_index(0)
    def walk(o, depth=0, out=None):
        out = [] if out is None else out
        out.append((\"  \"*depth) + repr(o.get_name()) + \" \" + o.get_role_name())
        for i in range(o.get_child_count()): walk(o.get_child_at_index(i), depth+1, out)
        return out
    print(\"TREE:\")
    [print(l) for l in walk(app)]
"
kill $APPPID 2>/dev/null
' 2>/dev/null
kill $XPID 2>/dev/null
