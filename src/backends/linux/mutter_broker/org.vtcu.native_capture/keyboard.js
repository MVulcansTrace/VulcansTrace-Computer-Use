// Keyboard-only, exact-window transactions in the explicitly opted-in cell.
// input-guard.c brackets Mutter's own event filter, before Wayland delivery.
import Clutter from 'gi://Clutter';
import GLib from 'gi://GLib';
import GObject from 'gi://GObject';
import Meta from 'gi://Meta';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';

// One model turn between focus and key; mutter_visual.py holds the same bound.
const KEYBOARD_LEASE_US = 120000000;

const CHORDS = new Map([
    ['Ctrl+L', [Clutter.KEY_Control_L, Clutter.KEY_l]],
    ['Ctrl+F', [Clutter.KEY_Control_L, Clutter.KEY_f]],
    ['Return', [Clutter.KEY_Return]],
    ['Escape', [Clutter.KEY_Escape]],
    ['Tab', [Clutter.KEY_Tab]],
    ['Shift+Tab', [Clutter.KEY_Shift_L, Clutter.KEY_Tab]],
    ['Up', [Clutter.KEY_Up]], ['Down', [Clutter.KEY_Down]],
    ['Left', [Clutter.KEY_Left]], ['Right', [Clutter.KEY_Right]],
    ['Home', [Clutter.KEY_Home]], ['End', [Clutter.KEY_End]],
    ['PageUp', [Clutter.KEY_Page_Up]], ['PageDown', [Clutter.KEY_Page_Down]],
]);
// Menu-type popups take the compositor's input grab; window activation is a
// no-op while one is mapped. Observed model-free in Papers: an open Main Menu
// popover kept the chooser from ever becoming the focus window.
const GRABBING_POPUPS = new Map([
    [Meta.WindowType.DROPDOWN_MENU, 'dropdown_menu'],
    [Meta.WindowType.POPUP_MENU, 'popup_menu'],
    [Meta.WindowType.COMBO, 'combo'],
    [Meta.WindowType.MENU, 'menu'],
]);

function refusal(code, message, outcome = 'not_applied') {
    return {status: outcome === 'unknown' ? 'error' : 'refused', code, message,
        outcome, dispatched: outcome === 'not_applied' ? false : null};
}

export class NativeKeyboard {
    constructor(validate, reply) {
        if (!GObject.signal_lookup('vtcu-key-event-before', global.display.constructor.$gtype) ||
            !GObject.signal_lookup('vtcu-key-event-after', global.display.constructor.$gtype))
            throw new Error('Native keyboard dispatch guard is not installed');
        this._seat = global.stage.context.get_backend().get_default_seat();
        if (this._devices().length !== 0)
            throw new Error('Keyboard input requires a private seat without another keyboard');
        this._validate = validate;
        this._reply = reply;
        this._device = null;
        this._virtual = null;
        this._leases = new Map();
        this._epoch = 0;
        this._pending = null;
        this._focusing = null;
        this._unknown = false;
        this._grab = null;
        this._signals = [
            global.display.connect('notify::focus-window', () => this._epoch++),
            global.display.connect('vtcu-key-event-before', (_display, event) => this._before(event)),
            global.display.connect('vtcu-key-event-after',
                (_display, event, processed, deferred) => this._after(event, processed, deferred)),
        ];
        try {
            // Device creation alone advertises wl_seat keyboard capability.
            // There is no priming key, dummy event, pointer or global click.
            this._virtual = this._seat.create_virtual_device(Clutter.InputDeviceType.KEYBOARD_DEVICE);
            if (!this._virtual)
                throw new Error('The compositor did not create a virtual keyboard');
        } catch (error) {
            this.destroy();
            throw error;
        }
    }

    _devices() {
        return this._seat.list_devices().filter(device =>
            (device.get_capabilities() & Clutter.InputCapabilities.KEYBOARD) !== 0);
    }

    status() {
        const devices = this._devices();
        if (!this._device && devices.length === 1)
            this._device = devices[0];
        return {keyboard_ready: !this._unknown && this._virtual !== null &&
            devices.length === 1 && devices[0] === this._device,
        keyboard_count: devices.length, input_unknown: this._unknown,
        dispatch_guard: 'mutter_event_filter', keys: [...CHORDS.keys()]};
    }

    _safe(binding, epoch = this._epoch) {
        const win = binding.window;
        if (!win || epoch !== this._epoch || global.display.get_focus_window() !== win ||
            global.stage.get_key_focus() !== null || global.stage.get_grab_actor() !== null ||
            Main.overview.visible || Main.sessionMode.isLocked || win.minimized ||
            Main.inputMethod.hasPreedit())
            return false;
        const actor = win.get_compositor_private();
        if (!actor || !actor.is_mapped())
            return false;
        return !this._hasTransient(win);
    }

    _hasTransient(win) {
        // A transient can receive Wayland keyboard focus while the display's
        // focus-window still identifies its parent. Never infer its receiver.
        // Clutter `is_mapped` races the first paint in the headless cell
        // (measured false for a visible chooser): read that way the guard handed the parent
        // a keyboard lease under its modal, or activated it and reported
        // `focus_unresolved`. Actor visibility is the signal the popup check
        // already trusts.
        return global.get_window_actors().some(other => other.meta_window !== win &&
            other.visible && other.meta_window.get_transient_for() === win);
    }

    _grabbingPopup() {
        // An xdg_popup's actor exists only while the popup does; the Clutter
        // mapped flag is not a liveness signal in the headless cell (it read
        // false for every window, the focused one included).
        for (const actor of global.get_window_actors()) {
            const win = actor.meta_window;
            const kind = GRABBING_POPUPS.get(win.get_window_type());
            if (!actor.visible || kind === undefined)
                continue;
            const parent = win.get_transient_for();
            const owner = parent ? `${JSON.stringify(parent.get_title() ?? '')} (window_id ${parent.get_id()})` : 'an unknown window';
            return `A mapped ${kind} popup owned by ${owner} holds the input grab; ` +
                'dismiss it through its owning window before focusing another';
        }
        return null;
    }

    focus(sender, binding, invocation) {
        this._leases.delete(binding.id);
        if (this._unknown)
            return this._reply(invocation, refusal('input_unknown', 'Prior keyboard input is unresolved', 'unknown'));
        if (this._pending || this._focusing)
            return this._reply(invocation, refusal('keyboard_busy', 'A native focus/key transaction is in flight'));
        if (!this.status().keyboard_ready)
            return this._reply(invocation, refusal('keyboard_unavailable', 'The private keyboard seat is not ready or has another keyboard'));
        if (Main.sessionMode.isLocked)
            return this._reply(invocation, refusal('session_locked', 'The private compositor session is locked'));
        if (Main.inputMethod.hasPreedit())
            return this._reply(invocation, refusal('input_method_composing',
                'Finish or cancel the existing composition through its owning workflow first'));
        if (this._hasTransient(binding.window))
            return this._reply(invocation, refusal('keyboard_receiver_obstructed',
                'A mapped transient can receive this window’s keyboard input; select its exact target'));
        const popup = this._grabbingPopup();
        if (popup)
            return this._reply(invocation, refusal('popup_grab_active', popup));
        const initial = global.display.get_focus_window();
        const job = {sender, binding, invocation, timer: 0, attempted: false,
            deadline: GLib.get_monotonic_time() + 3000000};
        this._focusing = job;
        try {
            this._validate(sender, binding.id);
            job.attempted = true;
            Main.activateWindow(binding.window);
            job.timer = GLib.timeout_add(GLib.PRIORITY_DEFAULT, 10, () => {
                try {
                    this._validate(sender, binding.id);
                    if (this._safe(binding)) {
                        const token = GLib.uuid_string_random();
                        this._leases.set(binding.id, {token, epoch: this._epoch,
                            expires: GLib.get_monotonic_time() + KEYBOARD_LEASE_US});
                        this._focusing = null;
                        job.timer = 0;
                        this._reply(invocation, {status: 'ok', outcome: 'applied', dispatched: true,
                            method: 'mutter_window_focus', keyboard_token: token, single_use: true,
                            focus_verified: true, focus_changed: initial !== binding.window,
                            focus_epoch: this._epoch, keys: [...CHORDS.keys()]});
                        return GLib.SOURCE_REMOVE;
                    }
                    if (GLib.get_monotonic_time() < job.deadline)
                        return GLib.SOURCE_CONTINUE;
                    throw new Error('Exact window focus did not become available');
                } catch (error) {
                    this._focusing = null;
                    job.timer = 0;
                    this._unknown = true;
                    this._reply(invocation, refusal('focus_unresolved', error.message, 'unknown'));
                    return GLib.SOURCE_REMOVE;
                }
            });
        } catch (error) {
            this._focusing = null;
            this._unknown ||= job.attempted;
            this._reply(invocation, refusal('focus_failed', error.message,
                job.attempted ? 'unknown' : 'not_applied'));
        }
    }

    key(sender, binding, token, chord, invocation) {
        const lease = this._leases.get(binding.id);
        this._leases.delete(binding.id); // Every attempt consumes this caller's authority.
        if (this._unknown)
            return this._reply(invocation, refusal('input_unknown', 'Prior keyboard input is unresolved', 'unknown'));
        if (!lease || lease.token !== token)
            return this._reply(invocation, refusal('keyboard_token_mismatch', 'Focus and capture this exact window again'));
        if (GLib.get_monotonic_time() >= lease.expires)
            return this._reply(invocation, refusal('keyboard_expired', 'Keyboard authority expired; focus again'));
        if (!CHORDS.has(chord))
            return this._reply(invocation, refusal('invalid_key', 'Use one of the explicitly advertised navigation chords'));
        if (this._pending || this._focusing)
            return this._reply(invocation, refusal('keyboard_busy', 'A native transaction is in flight'));
        if (!this.status().keyboard_ready || !this._safe(binding, lease.epoch))
            return this._reply(invocation, refusal('keyboard_focus_stale', 'Window focus or the private input seat changed'));
        const symbols = CHORDS.get(chord);
        let timestamp = GLib.get_monotonic_time();
        const events = [
            ...symbols.map(symbol => ({symbol, press: true, timestamp: ++timestamp})),
            ...[...symbols].reverse().map(symbol => ({symbol, press: false, timestamp: ++timestamp})),
        ];
        const pending = {sender, binding, invocation, chord, epoch: lease.epoch, events,
            index: 0, forwardedPresses: 0, suppressed: false, currentForwarded: false,
            nativeEvents: 0, deferrals: 0, timer: 0, finishing: false, problem: null};
        this._pending = pending;
        try {
            this._validate(sender, binding.id);
            pending.timer = GLib.timeout_add(GLib.PRIORITY_DEFAULT, 3000, () => {
                pending.timer = 0;
                this._finish(pending, 'keyboard_dispatch_timeout');
                return GLib.SOURCE_REMOVE;
            });
            this._queue(pending);
        } catch (error) {
            this._finish(pending, error.message);
        }
    }

    _queue(pending) {
        const event = pending.events[pending.index];
        this._virtual.notify_keyval(event.timestamp, event.symbol,
            event.press ? Clutter.KeyState.PRESSED : Clutter.KeyState.RELEASED);
    }

    _quarantine() {
        // Let Mutter update native key/modifier state without any Wayland
        // client or Shell actor receiving the remaining keys. The C shim
        // stops further Clutter propagation after Mutter's state update.
        if (!this._grab)
            this._grab = global.stage.grab(global.stage);
    }

    _matches(event, expected) {
        return expected && event.get_source_device() === this._device &&
            event.get_time_us() === expected.timestamp &&
            event.get_key_symbol() === expected.symbol &&
            event.type() === (expected.press ? Clutter.EventType.KEY_PRESS : Clutter.EventType.KEY_RELEASE) &&
            event.get_flags() === (expected.deferred ? Clutter.EventFlags.FLAG_INPUT_METHOD : 0);
    }

    _before(event) {
        try {
            const pending = this._pending;
            if (!pending) {
                this._unknown = true;
                this._quarantine();
                return 2;
            }
            const expected = pending.events[pending.index];
            const matches = this._matches(event, expected);
            if (!matches)
                pending.problem = 'unexpected_keyboard_event';
            let live = false;
            try {
                this._validate(pending.sender, pending.binding.id);
                live = this.status().keyboard_ready && this._safe(pending.binding, pending.epoch);
            } catch (_) {
                live = false;
            }
            pending.suppressed ||= !matches || !live;
            pending.currentForwarded = matches && !pending.suppressed;
            if (pending.suppressed)
                this._quarantine();
            return pending.suppressed ? 2 : 0;
        } catch (_) {
            this._unknown = true;
            return 1;
        }
    }

    _after(event, processed, deferred) {
        const pending = this._pending;
        if (!pending || !this._matches(event, pending.events[pending.index]))
            return;
        const expected = pending.events[pending.index];
        if (processed)
            pending.nativeEvents++;
        if (deferred) {
            // The first native filter pass can merely enqueue an IBus request.
            // Keep this event live until its identical INPUT_METHOD continuation
            // passes the same exact-window guard. Consumed/lost replies time out
            // as unknown; no fabricated delivery and no input-method bypass.
            expected.deferred = true;
            pending.deferrals++;
            return;
        }
        if (processed && pending.currentForwarded && expected.press)
            pending.forwardedPresses++;
        if (!processed)
            pending.problem = 'native_guard_failed';
        pending.index++;
        if (pending.index === pending.events.length && !pending.finishing) {
            pending.finishing = true;
            // Reply after the native filter returned and modifier cleanup ran.
            GLib.idle_add(GLib.PRIORITY_DEFAULT, () => {
                this._finish(pending, pending.problem);
                return GLib.SOURCE_REMOVE;
            });
        } else if (pending.index < pending.events.length) {
            try {
                this._queue(pending);
            } catch (error) {
                this._finish(pending, error.message);
            }
        }
    }

    _finish(pending, error) {
        if (this._pending !== pending)
            return;
        this._pending = null;
        if (pending.timer)
            GLib.source_remove(pending.timer);
        const complete = pending.index === pending.events.length;
        const allPresses = pending.forwardedPresses === pending.events.length / 2;
        const outcome = complete && !error && allPresses ? 'applied' :
            complete && !error && pending.forwardedPresses === 0 ? 'not_applied' : 'unknown';
        if (outcome === 'unknown') {
            this._unknown = true;
            this._quarantine();
            // Keep late/cleanup events quarantined until the owned cell ends.
            // Disposal queues releases for every held virtual key. They stay
            // quarantined; an interrupted IM round-trip cannot strand Control.
            this._virtual?.run_dispose();
            this._virtual = null;
        } else if (this._grab) {
            this._grab.dismiss();
            this._grab = null;
        }
        this._reply(pending.invocation, {status: outcome === 'applied' ? 'ok' :
            outcome === 'not_applied' ? 'refused' : 'error', outcome,
        dispatched: outcome === 'not_applied' ? false : outcome === 'applied' ? true : null,
        code: outcome === 'applied' ? 'keyboard_dispatched' : error || 'keyboard_focus_changed',
        method: 'mutter_guarded_keyboard', key: pending.chord, verified: false,
        native_events_processed: pending.nativeEvents, expected_events: pending.events.length,
        completed_key_events: pending.index, input_method_deferrals: pending.deferrals,
        forwarded_key_presses: pending.forwardedPresses,
        cleanup_releases_suppressed: pending.suppressed && allPresses,
        guard: 'exact_window_at_native_dispatch', focus_epoch: pending.epoch});
    }

    retire(bindingId) {
        this._leases.delete(bindingId);
        if (this._pending?.binding.id === bindingId) {
            this._pending.suppressed = true;
            this._quarantine();
        }
    }

    destroy() {
        if (this._pending)
            this._finish(this._pending, 'keyboard_controller_closed');
        if (this._focusing) {
            if (this._focusing.timer)
                GLib.source_remove(this._focusing.timer);
            this._reply(this._focusing.invocation, refusal('focus_unresolved', 'Keyboard controller closed', 'unknown'));
            this._focusing = null;
        }
        if (this._virtual) {
            this._virtual.run_dispose();
            this._virtual = null;
        }
        for (const signal of this._signals || [])
            global.display.disconnect(signal);
        this._signals = [];
        this._leases.clear();
        if (this._grab) {
            this._grab.dismiss();
            this._grab = null;
        }
    }
}
