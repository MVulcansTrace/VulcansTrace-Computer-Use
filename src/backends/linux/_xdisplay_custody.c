/* Custody of one libX11 display pointer, for x11_native.py.
 *
 * A plain C library with no Python API: x11_native loads it with ctypes
 * and it is built by setup.py. A "cell" is one pointer-sized word that
 * belongs to the Python record of a connection (x11_native._Display): the
 * Display* while the display is open, NULL otherwise.
 *
 * These two functions are the only code that changes a cell, and each
 * makes its change inside the same native call as the libX11 call the
 * change belongs to. The interpreter can stop the caller on its way in -
 * an audit hook, a signal, an argument it cannot convert, an allocation it
 * cannot make - or on its way out; it cannot stop it between the two:
 *
 *   - before a call is entered nothing has happened and the cell is as it
 *     was;
 *   - once vtcu_xdisplay_open has returned, a display that was opened is
 *     in the cell;
 *   - once vtcu_xdisplay_close has been entered, the display that was in
 *     the cell is out of it and is closed by this call and by no other.
 *
 * The libX11 functions are passed in rather than linked, so building this
 * file needs no X11 headers or libraries.
 */
#include <stdatomic.h>
#include <stddef.h>

typedef void *(*open_display_fn)(const char *name);
typedef int (*close_display_fn)(void *display);

/* Open a display into an empty cell.
 *
 * Returns 1 when a display was opened (it is in the cell), 0 when
 * open_display returned NULL (the cell stays empty), -1 when the cell
 * already held a display (nothing was opened). A record is opened once, by
 * the constructor that owns it; the check is not a guard against two
 * threads opening one cell at the same time. */
int vtcu_xdisplay_open(_Atomic(void *) *cell, open_display_fn open_display, const char *name)
{
    void *display;

    if (atomic_load(cell) != NULL)
        return -1;
    display = open_display(name);
    if (display == NULL)
        return 0;
    atomic_store(cell, display);
    return 1;
}

/* Take the display out of the cell and close it.
 *
 * Returns 1 when this call took a display and closed it, 0 when the cell
 * was empty: never opened, already closed, or taken by a call that is
 * closing it right now. The exchange is atomic, so of any number of
 * concurrent calls on one cell exactly one closes the display. */
int vtcu_xdisplay_close(_Atomic(void *) *cell, close_display_fn close_display)
{
    void *display = atomic_exchange(cell, NULL);

    if (display == NULL)
        return 0;
    close_display(display);
    return 1;
}
