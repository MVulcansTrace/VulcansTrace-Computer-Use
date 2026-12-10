// org.vtcu.native_capture — VTCU trusted compositor-side capture broker.
//
// GNOME Shell 50 user-session extension. The broker bus name is owned ONLY
// when the shell runs inside a VTCU nested development cell: the
// VTCU_NATIVE_CAPTURE_CELL=1 gate must be set AND the session bus must live
// beneath the private XDG_RUNTIME_DIR (unix:path=<runtime>/...). Outside a
// cell, enable() refuses to export anything. Trust boundary: same-user access
// to the cell-private session bus — this service never claims protection from
// malicious same-UID processes. Keyboard authority requires the separate
// VTCU_NATIVE_KEYBOARD_CELL=1 gate and native dispatch guard.
//
// Identity contract (never title/PID):
//   compositor_instance — fresh UUID minted on every enable(); every target
//     bound under an older instance is dead by construction.
//   window_id — decimal STRING of MetaWindow#get_id(), the same uint64 the
//     org.gnome.Mutter.ScreenCast RecordWindow API consumes as window-id.
//
// Binding rules (fail closed):
//   - only native Wayland MetaWindows (Meta.WindowClientType.WAYLAND);
//   - the actual MetaWindow object is retained per binding; a window that is
//     unmanaged or replaced fails closed (WindowNotFound) and its binding is
//     retired;
//   - one binding per D-Bus caller; Bind retires the caller's previous one;
//   - Validate/Release require the original caller (WrongCaller otherwise);
//   - vanished callers are reaped via org.freedesktop.DBus.NameOwnerChanged.

import GLib from 'gi://GLib';
import Gio from 'gi://Gio';
import Meta from 'gi://Meta';
import 'cairo';

import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';
import {NativeKeyboard} from './keyboard.js';

const LOG_TAG = 'org.vtcu.native_capture';
const BUS_NAME = 'org.vtcu.NativeCapture';
const OBJECT_PATH = '/org/vtcu/NativeCapture';
const INTERFACE_NAME = 'org.vtcu.NativeCapture';
const ERROR_PREFIX = 'org.vtcu.NativeCapture.Error.';

const REASONS = {
    INVALID_ARGUMENT: 'InvalidArgument',
    INSTANCE_MISMATCH: 'InstanceMismatch',
    WINDOW_NOT_FOUND: 'WindowNotFound',
    UNKNOWN_BINDING: 'UnknownBinding',
    WRONG_CALLER: 'WrongCaller',
    CAPTURE_FAILED: 'CaptureFailed',
    INTERNAL: 'Internal',
    KEYBOARD_UNAVAILABLE: 'KeyboardUnavailable',
};

const INTERFACE_XML = `
<node>
  <interface name="org.vtcu.NativeCapture">
    <method name="ListWindows">
      <arg type="s" direction="out" name="json"/>
    </method>
    <method name="Bind">
      <arg type="s" direction="in" name="target_json"/>
      <arg type="s" direction="out" name="json"/>
    </method>
    <method name="Validate">
      <arg type="s" direction="in" name="binding_id"/>
      <arg type="s" direction="out" name="json"/>
    </method>
    <method name="Capture">
      <arg type="s" direction="in" name="binding_id"/>
      <arg type="h" direction="out" name="png_fd"/>
      <arg type="s" direction="out" name="receipt_json"/>
    </method>
    <method name="Focus">
      <arg type="s" direction="in" name="binding_id"/>
      <arg type="s" direction="out" name="json"/>
    </method>
    <method name="Key">
      <arg type="s" direction="in" name="binding_id"/>
      <arg type="s" direction="in" name="keyboard_token"/>
      <arg type="s" direction="in" name="key"/>
      <arg type="s" direction="out" name="json"/>
    </method>
    <method name="Release">
      <arg type="s" direction="in" name="binding_id"/>
    </method>
  </interface>
</node>`;

function dbusError(reason, message) {
    const error = new Error(message);
    error.dbusReason = reason;
    return error;
}

// The broker exists only inside an opt-in private cell: the environment flag
// must authorize it and the session bus must be the private bus beneath the
// cell's XDG_RUNTIME_DIR (the cell sets DBUS_SESSION_BUS_ADDRESS to
// unix:path=<runtime>/bus).
function cellEnvironmentAuthorized() {
    if (GLib.getenv('VTCU_NATIVE_CAPTURE_CELL') !== '1')
        return false;
    const runtimeDir = GLib.getenv('XDG_RUNTIME_DIR');
    if (!runtimeDir)
        return false;
    const busAddress = GLib.getenv('DBUS_SESSION_BUS_ADDRESS');
    if (!busAddress)
        return false;
    return busAddress === `unix:path=${runtimeDir}/bus`
        && GLib.get_tmp_dir() === runtimeDir;
}

class NativeCaptureBroker {
    constructor() {
        this._instance = GLib.uuid_string_random();
        this._bindings = new Map();        // binding_id -> binding
        this._callerBindings = new Map();  // sender unique name -> binding_id
        this._connection = null;
        this._objectId = 0;
        this._signalId = 0;
        this._ifaceInfo = Gio.DBusNodeInfo.new_for_xml(INTERFACE_XML).lookup_interface(INTERFACE_NAME);
        this._keyboard = GLib.getenv('VTCU_NATIVE_KEYBOARD_CELL') === '1'
            ? new NativeKeyboard(this._validate.bind(this), this._returnJson.bind(this)) : null;
        this._ownerId = Gio.bus_own_name(
            Gio.BusType.SESSION,
            BUS_NAME,
            Gio.BusNameOwnerFlags.NONE,
            this._onBusAcquired.bind(this),
            this._onNameAcquired.bind(this),
            this._onNameLost.bind(this)
        );
    }

    destroy() {
        if (this._objectId !== 0 && this._connection) {
            try {
                this._connection.unregister_object(this._objectId);
            } catch (e) {
                // connection already closed
            }
            this._objectId = 0;
        }
        if (this._signalId !== 0 && this._connection) {
            try {
                this._connection.signal_unsubscribe(this._signalId);
            } catch (e) {
                // connection already closed
            }
            this._signalId = 0;
        }
        if (this._ownerId !== 0) {
            Gio.bus_unown_name(this._ownerId);
            this._ownerId = 0;
        }
        this._keyboard?.destroy();
        this._keyboard = null;
        this._clearBindings();
        this._connection = null;
    }

    // ── Bus lifecycle ───────────────────────────────────────────────────

    _onBusAcquired(connection) {
        this._connection = connection;
        this._objectId = connection.register_object(
            OBJECT_PATH, this._ifaceInfo, this._onMethodCall.bind(this), null, null);
        this._signalId = connection.signal_subscribe(
            'org.freedesktop.DBus',
            'org.freedesktop.DBus',
            'NameOwnerChanged',
            '/org/freedesktop/DBus',
            null,
            Gio.DBusSignalFlags.NONE,
            this._onNameOwnerChanged.bind(this)
        );
    }

    _onNameAcquired(connection, name) {
        log(`${LOG_TAG}: broker ready on ${name} (instance ${this._instance})`);
    }

    _onNameLost() {
        log(`${LOG_TAG}: lost ${BUS_NAME}; clearing bindings`);
        this._clearBindings();
    }

    // ── Method dispatch ─────────────────────────────────────────────────

    _onMethodCall(connection, sender, path, iface, method, params, invocation) {
        let keyboardStarted = false;
        try {
            switch (method) {
            case 'ListWindows':
                this._returnJson(invocation, this._listWindows());
                break;
            case 'Bind':
                this._returnJson(invocation, this._bind(sender, params.deepUnpack()[0]));
                break;
            case 'Validate':
                this._returnJson(invocation, this._validate(sender, params.deepUnpack()[0]));
                break;
            case 'Capture':
                this._capture(sender, params.deepUnpack()[0], invocation);
                break;
            case 'Focus':
            case 'Key': {
                if (!this._keyboard)
                    throw dbusError(REASONS.KEYBOARD_UNAVAILABLE, 'This cell was not started with --keyboard-input');
                const values = params.deepUnpack();
                const binding = this._requireBinding(sender, values[0]);
                this._validate(sender, binding.id);
                keyboardStarted = true;
                if (method === 'Focus')
                    this._keyboard.focus(sender, binding, invocation);
                else
                    this._keyboard.key(sender, binding, values[1], values[2], invocation);
                break;
            }
            case 'Release':
                this._release(sender, params.deepUnpack()[0]);
                invocation.return_value(null);
                break;
            default:
                throw dbusError(REASONS.INTERNAL, `unknown method ${iface}.${method}`);
            }
        } catch (e) {
            if (method === 'Focus' || method === 'Key') {
                if (keyboardStarted && this._keyboard)
                    this._keyboard._unknown = true;
                this._returnJson(invocation, {
                    status: keyboardStarted ? 'error' : 'refused',
                    code: e.dbusReason ?? 'keyboard_failed', message: e.message,
                    outcome: keyboardStarted ? 'unknown' : 'not_applied',
                    dispatched: keyboardStarted ? null : false,
                });
                return;
            }
            invocation.return_dbus_error(
                ERROR_PREFIX + (e.dbusReason ?? REASONS.INTERNAL),
                `${e.message}`
            );
        }
    }

    _returnJson(invocation, payload) {
        invocation.return_value(GLib.Variant.new('(s)', [JSON.stringify(payload)]));
    }

    // ── Identity resolution ─────────────────────────────────────────────

    // Live enumeration of native Wayland client windows, keyed by the
    // MetaWindow id that org.gnome.Mutter.ScreenCast's RecordWindow consumes.
    _liveWaylandWindows() {
        const byId = new Map();
        for (const actor of global.get_window_actors()) {
            const win = actor.meta_window;
            if (!win || win.get_client_type() !== Meta.WindowClientType.WAYLAND)
                continue;
            const id = win.get_id();
            if (!Number.isSafeInteger(id) || id <= 0)
                throw dbusError(REASONS.INTERNAL, 'Mutter window ID is not exactly representable');
            byId.set(id, win);
        }
        return byId;
    }

    _windowRecord(win, windowId) {
        const frame = win.get_frame_rect();
        const buffer = win.get_buffer_rect();
        return {
            target: {
                compositor_instance: this._instance,
                window_id: String(windowId),
            },
            pid: win.get_pid(),
            title: win.get_title() ?? '',
            client_type: 'wayland',
            a11y_address: {
                bus_name: win.a11y_dbus_name ?? null,
                object_path: win.a11y_object_path ?? null,
            },
            buffer: {
                x: buffer.x,
                y: buffer.y,
                width: buffer.width,
                height: buffer.height,
            },
            frame: {
                x: frame.x,
                y: frame.y,
                width: frame.width,
                height: frame.height,
            },
        };
    }

    // ── Methods ─────────────────────────────────────────────────────────

    _listWindows() {
        const windows = [];
        for (const [id, win] of this._liveWaylandWindows())
            windows.push(this._windowRecord(win, id));
        windows.sort((a, b) => Number(a.target.window_id) - Number(b.target.window_id));
        const listing = {version: 1, compositor_instance: this._instance, windows};
        if (this._keyboard)
            listing.keyboard = this._keyboard.status();
        return listing;
    }

    // target_json is the inner target object from ListWindows, exactly
    // {"compositor_instance": "<uuid>", "window_id": "<decimal str>"}.
    // Anything else — wrapped payloads, extra keys, title/PID binding — is
    // rejected fail closed.
    _parseTarget(text) {
        if (typeof text !== 'string')
            throw dbusError(REASONS.INVALID_ARGUMENT, 'target_json must be a JSON string');
        let obj;
        try {
            obj = JSON.parse(text);
        } catch (e) {
            throw dbusError(REASONS.INVALID_ARGUMENT, `target_json is not valid JSON: ${e.message}`);
        }
        if (obj === null || typeof obj !== 'object' || Array.isArray(obj))
            throw dbusError(REASONS.INVALID_ARGUMENT, 'target_json must be a JSON object');
        const keys = Object.keys(obj).sort();
        if (JSON.stringify(keys) !== JSON.stringify(['compositor_instance', 'window_id']))
            throw dbusError(REASONS.INVALID_ARGUMENT,
                'target must contain exactly compositor_instance and window_id');
        const {compositor_instance: instance, window_id: windowId} = obj;
        if (typeof instance !== 'string' || instance.length === 0)
            throw dbusError(REASONS.INVALID_ARGUMENT, 'compositor_instance must be a non-empty string');
        if (typeof windowId !== 'string' || !/^[0-9]+$/.test(windowId))
            throw dbusError(REASONS.INVALID_ARGUMENT,
                `window_id must be a decimal string, got ${JSON.stringify(windowId)}`);
        const id = Number(windowId);
        if (!Number.isSafeInteger(id) || id <= 0)
            throw dbusError(REASONS.INVALID_ARGUMENT, `window_id out of range: ${windowId}`);
        return {compositorInstance: instance, windowId: id};
    }

    _bind(sender, text) {
        const target = this._parseTarget(text);
        if (target.compositorInstance !== this._instance) {
            throw dbusError(REASONS.INSTANCE_MISMATCH,
                `target compositor_instance ${target.compositorInstance} is not the live instance ${this._instance}`);
        }
        const win = this._liveWaylandWindows().get(target.windowId);
        if (!win) {
            throw dbusError(REASONS.WINDOW_NOT_FOUND,
                `no live native Wayland window with id ${target.windowId}`);
        }
        // One binding per D-Bus caller: retire any previous binding first.
        this._retireCaller(sender);
        const bindingId = GLib.uuid_string_random();
        const binding = {
            id: bindingId,
            sender,
            windowId: target.windowId,
            window: win,
            unmanagedId: 0,
        };
        binding.unmanagedId = win.connect('unmanaged', () => this._onWindowUnmanaged(bindingId));
        this._bindings.set(bindingId, binding);
        this._callerBindings.set(sender, bindingId);
        return {
            target: {
                compositor_instance: target.compositorInstance,
                window_id: String(target.windowId),
            },
            binding_id: bindingId,
            window: this._windowRecord(win, target.windowId),
        };
    }

    _validate(sender, bindingId) {
        const binding = this._requireBinding(sender, bindingId);
        // The window must still be managed AND be the exact MetaWindow object
        // this binding retained; an id-reusing replacement never matches.
        const win = this._liveWaylandWindows().get(binding.windowId);
        if (win !== binding.window) {
            this._retireBinding(binding);
            throw dbusError(REASONS.WINDOW_NOT_FOUND,
                `bound window ${binding.windowId} is no longer managed (closed or replaced)`);
        }
        // Metadata is recomputed from the live window: the receipt is fresh.
        return {
            target: {
                compositor_instance: this._instance,
                window_id: String(binding.windowId),
            },
            binding_id: binding.id,
            window: this._windowRecord(win, binding.windowId),
        };
    }

    _capture(sender, bindingId, invocation) {
        this._validate(sender, bindingId);
        const binding = this._requireBinding(sender, bindingId);
        const actor = binding.window.get_compositor_private();
        if (!actor || actor.meta_window !== binding.window)
            throw dbusError(REASONS.WINDOW_NOT_FOUND, 'Bound window actor is unavailable');

        let fd = -1;
        let path = null;
        let descriptors = null;
        let image = null;
        try {
            // This is the bound actor, not the stage, a monitor, or the focused
            // window. A null clip preserves the complete composited buffer.
            image = actor.get_image(null);
            if (!image)
                throw new Error('The bound actor has no readable image');
            const width = image.getWidth();
            const height = image.getHeight();
            if (width <= 0 || height <= 0)
                throw new Error('The bound actor produced an empty image');
            [fd, path] = GLib.file_open_tmp('vtcu-window-XXXXXX');
            image.writeToPNG(path);
            image.finish();
            image = null;
            const receipt = this._validate(sender, bindingId);
            receipt.capture_id = GLib.uuid_string_random();
            receipt.provider = 'mutter_window_actor';
            receipt.captured_at = new Date().toISOString();
            receipt.frame = {width, height, format: 'PNG'};
            receipt.coordinate_space = 'window_buffer';
            receipt.atspi_binding = 'unproven';
            receipt.input_authority = false;
            descriptors = new Gio.UnixFDList();
            const index = descriptors.append(fd);
            GLib.close(fd);
            fd = -1;
            if (GLib.unlink(path) !== 0)
                throw new Error('Could not remove the private frame file');
            path = null;
            invocation.return_value_with_unix_fd_list(
                new GLib.Variant('(hs)', [index, JSON.stringify(receipt)]), descriptors);
            // The queued D-Bus message still borrows this FD list. Close its
            // sender copies only after delivery, rather than waiting for GJS GC.
            const sentDescriptors = descriptors;
            this._connection.flush(null, (connection, result) => {
                try {
                    connection.flush_finish(result);
                } catch (e) {
                    logError(e, `${LOG_TAG}: PNG reply flush failed`);
                } finally {
                    for (const descriptor of sentDescriptors.steal_fds())
                        GLib.close(descriptor);
                }
            });
            descriptors = null;
        } catch (e) {
            if (descriptors) {
                for (const descriptor of descriptors.steal_fds())
                    GLib.close(descriptor);
            }
            if (e.dbusReason)
                throw e;
            throw dbusError(REASONS.CAPTURE_FAILED, e.message);
        } finally {
            if (fd >= 0)
                GLib.close(fd);
            if (path !== null)
                GLib.unlink(path);
            if (image)
                image.finish();
        }
    }

    _release(sender, bindingId) {
        const binding = this._requireBinding(sender, bindingId);
        this._retireBinding(binding);
    }

    // ── Binding bookkeeping ─────────────────────────────────────────────

    _requireBinding(sender, bindingId) {
        if (typeof bindingId !== 'string' || bindingId.length === 0)
            throw dbusError(REASONS.UNKNOWN_BINDING, `malformed binding_id ${JSON.stringify(bindingId)}`);
        const binding = this._bindings.get(bindingId);
        if (!binding)
            throw dbusError(REASONS.UNKNOWN_BINDING, `no live binding ${bindingId}`);
        if (binding.sender !== sender)
            throw dbusError(REASONS.WRONG_CALLER,
                `binding ${bindingId} belongs to another D-Bus caller`);
        return binding;
    }

    _retireBinding(binding) {
        this._keyboard?.retire(binding.id);
        if (binding.unmanagedId && binding.window) {
            try {
                binding.window.disconnect(binding.unmanagedId);
            } catch (e) {
                // window object already destroyed
            }
        }
        binding.window = null;
        this._bindings.delete(binding.id);
        if (this._callerBindings.get(binding.sender) === binding.id)
            this._callerBindings.delete(binding.sender);
    }

    _retireCaller(sender) {
        const id = this._callerBindings.get(sender);
        if (id === undefined)
            return;
        const binding = this._bindings.get(id);
        if (binding)
            this._retireBinding(binding);
    }

    _clearBindings() {
        for (const binding of [...this._bindings.values()])
            this._retireBinding(binding);
    }

    _onWindowUnmanaged(bindingId) {
        const binding = this._bindings.get(bindingId);
        if (binding)
            this._retireBinding(binding);
    }

    // Reap bindings whose caller vanished from the bus.
    _onNameOwnerChanged(connection, senderName, path, iface, signal, params) {
        const [name, , newOwner] = params.deepUnpack();
        if (newOwner === '')
            this._retireCaller(name);
    }
}

export default class NativeCaptureBrokerExtension extends Extension {
    enable() {
        this._broker = null;
        if (!cellEnvironmentAuthorized()) {
            log(`${LOG_TAG}: refusing to start — requires VTCU_NATIVE_CAPTURE_CELL=1 `
                + 'and a session bus beneath XDG_RUNTIME_DIR');
            return;
        }
        try {
            this._broker = new NativeCaptureBroker();
        } catch (e) {
            log(`${LOG_TAG}: broker startup failed: ${e.message}`);
            this._broker = null;
        }
    }

    disable() {
        if (this._broker) {
            this._broker.destroy();
            this._broker = null;
        }
    }
}
