/* Private GNOME-cell keyboard dispatch seam.
 *
 * Mutter installs its Clutter event filter before Shell extensions load. A
 * later JS event filter or captured-event handler is therefore too late to
 * guard Wayland delivery. Interpose filter registration only in the explicitly
 * opted-in private compositor, and bracket its MetaDisplay callback with two
 * GObject signals. No private struct layouts or instruction patching are used.
 *
 * These are stable public C ABI declarations, not Mutter development headers.
 * Keeping this tiny shim header-independent lets the optional cell compile it
 * with its C compiler without replacing the installed GNOME/GLib packages.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uintptr_t GType;
typedef int gboolean;
typedef unsigned int guint;
typedef gboolean (*Filter)(const void *, void *, void *);
typedef void (*Destroy)(void *);
typedef guint (*AddFilter)(void *, Filter, Destroy, void *);
typedef gboolean (*InputFilter)(void *, const void *);
struct EnumValue { int value; const char *name; const char *nick; };
extern GType g_type_from_name(const char *);
extern void *g_type_class_ref(GType);
extern void g_type_class_unref(void *);
extern const struct EnumValue *g_enum_get_value_by_name(void *, const char *);
extern guint g_signal_new(const char *, GType, unsigned int, guint,
                          void *, void *, void *, GType, guint, ...);
extern gboolean g_signal_has_handler_pending(void *, guint, guint, gboolean);
extern void g_signal_emit(void *, guint, guint, ...);
extern GType clutter_event_get_type(void);
extern GType clutter_event_type_get_type(void);
extern int clutter_event_type(const void *);

struct WrappedFilter { Filter callback; Destroy destroy; void *data; };
static AddFilter original_add;
static InputFilter original_input_filter;
struct DispatchContext { const void *event; int mode; gboolean deferred; };
static _Thread_local struct DispatchContext *current_dispatch;
static void *(*get_global)(void);
static void *(*get_display)(void *);
static guint before_signal, after_signal;
static int key_press, key_release;
static gboolean enabled;

__attribute__((constructor)) static void initialize(void)
{
    const char *gate = getenv("VTCU_NATIVE_KEYBOARD_CELL");
    const char *capture = getenv("VTCU_NATIVE_CAPTURE_CELL");
    const char *runtime = getenv("XDG_RUNTIME_DIR");
    const char *bus = getenv("DBUS_SESSION_BUS_ADDRESS");
    const char *tmp = getenv("TMPDIR");
    if (!gate || strcmp(gate, "1") || !capture || strcmp(capture, "1") ||
        !runtime || !bus || !tmp || strcmp(runtime, tmp))
        return;
    size_t size = strlen(runtime) + sizeof("unix:path=/bus");
    char *expected = malloc(size);
    if (!expected)
        abort();
    snprintf(expected, size, "unix:path=%s/bus", runtime);
    enabled = strcmp(bus, expected) == 0;
    free(expected);
    /* Never preload the shim into children launched by this compositor. */
    if (enabled)
        unsetenv("LD_PRELOAD");
}

static void register_signals(void)
{
    GType display_type = g_type_from_name("MetaDisplay");
    if (before_signal || !display_type)
        return;
    get_global = dlsym(RTLD_DEFAULT, "shell_global_get");
    get_display = dlsym(RTLD_DEFAULT, "shell_global_get_display");
    if (!get_global || !get_display)
        return;
    void *enum_class = g_type_class_ref(clutter_event_type_get_type());
    const struct EnumValue *press = g_enum_get_value_by_name(enum_class, "CLUTTER_KEY_PRESS");
    const struct EnumValue *release = g_enum_get_value_by_name(enum_class, "CLUTTER_KEY_RELEASE");
    if (!press || !release)
        abort();
    key_press = press->value;
    key_release = release->value;
    g_type_class_unref(enum_class);
    /* G_SIGNAL_RUN_LAST = 1 << 1; zero class offset, generic marshalling. */
    before_signal = g_signal_new("vtcu-key-event-before", display_type, 2, 0,
                                 NULL, NULL, NULL, g_type_from_name("gint"),
                                 1, clutter_event_get_type());
    after_signal = g_signal_new("vtcu-key-event-after", display_type, 2, 0,
                                NULL, NULL, NULL, g_type_from_name("void"),
                                3, clutter_event_get_type(), g_type_from_name("gboolean"),
                                g_type_from_name("gboolean"));
}

static gboolean dispatch(const void *event, void *actor, void *data)
{
    struct WrappedFilter *wrapped = data;
    int type = clutter_event_type(event);
    if (type != key_press && type != key_release)
        return wrapped->callback(event, actor, wrapped->data);
    void *display = get_display ? get_display(get_global()) : NULL;
    if (wrapped->data != display)
        return wrapped->callback(event, actor, wrapped->data);
    /* No live controller means no raw keyboard delivery in this opted-in cell. */
    if (!before_signal || !g_signal_has_handler_pending(display, before_signal, 0, 0))
        return 1;
    /* 0 = forward, 1 = stop, 2 = native state cleanup behind a stage grab. */
    struct DispatchContext current = {event, 1, 0};
    g_signal_emit(display, before_signal, 0, event, &current.mode);
    gboolean processed = 0;
    if (current.mode == 0 || current.mode == 2) {
        struct DispatchContext *previous = current_dispatch;
        current_dispatch = &current;
        wrapped->callback(event, actor, wrapped->data);
        current_dispatch = previous;
        processed = 1;
    }
    g_signal_emit(display, after_signal, 0, event, processed, current.deferred);
    /* The compositor already processed this key, or the guard refused it.
     * Do not let a Shell actor or a later filter handle it a second time. */
    return 1;
}

gboolean clutter_input_focus_filter_event(void *focus, const void *event)
{
    if (!original_input_filter) {
        original_input_filter = dlsym(RTLD_NEXT, "clutter_input_focus_filter_event");
        if (!original_input_filter)
            abort();
    }
    struct DispatchContext *current = current_dispatch;
    /* Refused keys may clear native modifier state, never enter an IM engine. */
    if (current && current->event == event && current->mode == 2)
        return 0;
    gboolean deferred = original_input_filter(focus, event);
    if (current && current->event == event && deferred)
        current->deferred = 1;
    return deferred;
}

static void dispose(void *data)
{
    struct WrappedFilter *wrapped = data;
    if (wrapped->destroy)
        wrapped->destroy(wrapped->data);
    free(wrapped);
}

guint clutter_event_add_filter(void *stage, Filter callback, Destroy destroy, void *data)
{
    if (!original_add) {
        original_add = dlsym(RTLD_NEXT, "clutter_event_add_filter");
        if (!original_add)
            abort();
    }
    if (!enabled)
        return original_add(stage, callback, destroy, data);
    register_signals();
    struct WrappedFilter *wrapped = malloc(sizeof(*wrapped));
    if (!wrapped)
        abort();
    *wrapped = (struct WrappedFilter){callback, destroy, data};
    return original_add(stage, dispatch, dispose, wrapped);
}
