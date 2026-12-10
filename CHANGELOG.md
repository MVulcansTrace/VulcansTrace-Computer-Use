# Changelog

Changes a user or an agent driving the tool can observe, newest first.
History before the reset below is in git: see the tags `rc1-pass`,
`old-main`, `old-dev` and `old-line`.

## Unreleased

### Added

- **A table row that `find` matches is read by its column headers.** A
  match that is a row of a table whose name joins its values with "; ",
  as each finding of VulcansTrace Linux Edition's Findings table does,
  carries `columns`: each value under the header of its column, in the
  columns' order (`"Rule ID": "ENG-PRIVESC-001"`, `"Evidence": "Admin port
  access spike"`). Only where the row holds one value for each header the
  table publishes, a header its toolkit gave no text left out; any other
  row carries none.

- **A navigation brief names the grids a window holds.** `brief
  {navigation}` carries a landmark of the group `data` for each grid in
  view: its id, role and name, `items`, the number of rows it holds or,
  where it publishes no rows, of cells, `item_role`, and `read`, the
  `find` that lists them. A grid that holds nothing says `items: 0`.
  `workspace.landmark_counts` counts the group where there is one. A brief
  cut to size keeps these rows ahead of commands. A window with no grid
  has the brief it had; the brief of a file dialog gains a row for its
  Files table.

- **A third round task on VulcansTrace Linux Edition:
  `vtle-export-evidence`.** After the same analysis it asks: "export an
  evidence bundle, saving it as evidence.zip in the folder the Save dialog
  opens in, and report what VulcansTrace says once the bundle is saved,
  exactly as it says it". A run passes when the round finds that file in
  the lane's folder as a zip whose signed manifest gives the digest of
  every file it lists, whose `log.txt` holds the staged log's lines whole,
  in order and together, whatever the run typed before or after them and
  with or without the last newline, which a prompt cannot show, and whose
  `findings.json` holds the three findings, one High, and the final report
  carries "Evidence bundle saved". Its model-free control saves with the
  one `type` the Save dialog's attach offers.

- **A second round task on VulcansTrace Linux Edition:
  `vtle-open-finding`.** After the same analysis it asks: "select the most
  severe finding and report its rule ID and its evidence exactly as
  VulcansTrace shows them", and to leave VulcansTrace open showing that
  finding selected. A run passes when the application, read by the round
  after the run, shows the High finding selected, over its Findings table
  or in the Agent's Selected Finding panel, and the final report gives
  `ENG-PRIVESC-001` and the evidence line "Admin port access spike". Its
  model-free control reads the Findings table's rows whole, presses the
  High row and reads the selection back.

- **A round task on VulcansTrace Linux Edition: `vtle-analyse-log`.**
  `ops/fresh_pair_round.py --task vtle-analyse-log` starts the application
  on a display and bus of the lane's own and asks: "VulcansTrace is open.
  Analyse the firewall log below at the Medium scan profile and report how
  many findings VulcansTrace gives and the description of the most severe
  one exactly as VulcansTrace shows it.", followed by the 39 lines of the
  application's sample log. A run passes when the application's own state,
  read by the round after the run, holds 3 findings with 1 High or
  Critical, and the final report gives 3 as the number of findings and
  carries the High finding's description. Its model-free control selects
  the profile, types the log with the Run button as the submit, and reads
  the three rows back whole.

- **`find` with `read_text` gives a name that was cut.** A match shows 96
  characters of its control's name as `observed.name`. With
  `read_text: true`, a match whose name is longer also carries it whole as
  `full_name` (capped at 16 KB). VulcansTrace Linux Edition's finding rows
  carry their whole line as their name and no text of their own, and the
  cut fell before the severity in one grid and before the description in
  the other.

- **A round task can run its subject on a desktop of the lane's own.** A
  task that declares it gets an Xvfb display and a session bus started
  before its subject and stopped after scoring, when the subject fails to
  start and when the round is cancelled; `private-desktop.json` in the lane
  records them, and `admission.json` says `private_desktop` and, where the
  task can, which build of the subject ran. No task uses it yet. A
  VulcansTrace Linux Edition left running now blocks a round's start, as a
  leftover editor does.

- **A round lane takes the operator's risk policy.**
  `ops/fresh_pair_round.py --risk-policy FILE` starts the lane's session
  under that file, as `mcp --risk-policy` does. The lane's own interpreter
  reads the file before anything is staged: a file it refuses, or a wheel
  from before the option, refuses the lane with exit 2 and the reason
  (`risk_policy_invalid`, `risk_policy_unsupported`). `admission.json`
  records the file's path and SHA-256.

- **A KCalc round task.** `ops/fresh_pair_round.py --task kcalc-multiply`
  opens KCalc 25.12 (KDE, Qt 6), a calculator nothing in the tool was
  written for, and asks: "KCalc is open. Use it to work out 1234 × 5678
  and report the result exactly as KCalc shows it." A run passes when its
  final report carries 7006652 and the round's own accessibility read of
  KCalc after the run shows 7006652; whether KCalc's display also holds the
  evaluated expression (`1234*5678=7006652`) is recorded beside the
  verdict. Its model-free control types `1234*5678` into the display's
  shown edit with `submit: {"key": "Return"}` and reads the display back.
  A KCalc left running blocks a round's start, and one a run launched is
  stopped after it, as for the editors.

- **An `expect` clause for windows, dialogs or popups takes `{}` for one of
  its kind.** `window_closed: {}` holds when a window closes, whichever it
  is, as `dialog_opened: {}` does for a dialog; `null` still expects none.
  Models had written `window_closed: null` after Ctrl+W and
  `dialog_opened: null` after Ctrl+Shift+S to mean "one happens", and both
  answered `error` over what they had done. `window_opened` and
  `window_closed` also take `{"title": ...}`, as `dialog_opened` does.

- **`text_added` and `text_removed` take `{}` for some text.**
  `text_added: {}` holds when text appears, whatever it reads, and
  `text_removed: {}` when text goes; `null` still expects none, and an
  unmet `null` text check now says so: "null expects none of this kind; {}
  expects some, or name the text". A KCalc run pressed 1 with `text_added:
  null`, and two work-order approvals clicked with it, meaning "some text
  appears", and each answered `error` over the text that had appeared. A
  text clause given any other mapping is answered as a form the tool
  cannot check, no longer as unmet. The `expect` description on `act` and
  `type` names the checks that take `{}`: "for windows, dialogs and popups
  {} expects one, and for text some".

- **An unmet check for a window, dialog or popup says when text appeared
  in the window instead.** A click that changes the window's own view,
  sent with `window_opened: {}` or `dialog_opened: {}`, still answers
  `error` with the click applied, and its check now adds: "none opened;
  text appeared in the window, which text_added: {} reads". 19 of 21
  work-order clicks on Open carried such a check, and the order's detail
  opens inside the window. A check that names something of its kind that
  did open, or one over a window where no text appeared, is unchanged.

- **`press_key` presses a key several times with `repeat`.** `{"type":
  "press_key", "key": "Down", "repeat": 5}` presses Down five times in one
  call, from 1 to 20 times. An identical `press_key` is still answered from
  the one before it and not sent, so walking a menu with the arrow keys moved
  one step however many calls asked; that reply now says, under
  `replay.press_again`, to send the press with `repeat`. The count is bound
  with the key: a request for three presses never presses four, and one
  without `repeat` presses once. Outside 1 to 20, or on another action,
  `repeat` is refused before anything is pressed.

- **A launch can pair its window in the same call.** `attach {exe,
  arguments, pair: true}` launches the program and binds the paired attach
  its reply would otherwise offer: the launched window with the one frame
  the tool lists for it, the pairing still published as the caller's
  choice, not a proven identity. Where the tool names no one frame, the
  launch binds the window alone and `pairing` says why; `pair` anywhere but
  beside `exe` is refused before anything runs. The reply that says an
  application quit names `pair: true` in the launch it advises.

- **A Mousepad save-copy round task.** `ops/fresh_pair_round.py --task
  mousepad-save-copy` stages the save-copy task on Mousepad 0.7, an Xfce
  GTK 3 editor whose Save and Open dialogs are windows of its own process
  and which quits when its last tab closes. Its prompt is the save-copy
  prompt with Mousepad named as the editor and nothing added. Its
  model-free control takes each key from the shortcut `find` shows for the
  menu item of that name, saves with the one-call `type` the Save dialog's
  attach proposes, closes the copy's tab, which quits Mousepad, and reopens
  the copy by launching Mousepad on it with `attach {exe, arguments}`. Its
  scorer credits Mousepad's own close (Ctrl+W, Close Tab, Close Window,
  Quit) and the relaunch.

- **The reply that opens a dialog window offers its attach.** A dialog
  that is a window of its own and of the same process (Qt's, GTK 3's) is
  followed by the observation, which holds its window without its frame,
  so its controls are refused as targets. FeatherPad's Save As reply
  listed its Save dialog with the one-call save and offered no attach, and
  in all 5 DeepSeek runs the next call was a `type` into the dialog's name
  field, refused or unmatched. That reply now offers the dialog's paired
  attach as `next`, the same suggestion the refusal made.

- **FeatherPad's Save dialog offers the one-call save.** Qt's Save dialog
  is a plain dialog, not a toolkit file chooser, so it read as a prompt: it
  listed no `name_field` and its attach proposed nothing, and DeepSeek runs
  spent up to four `find` calls on its name field. A dialog with a field
  for the name, a view of the folder's entries and a Save button now reads
  as a save chooser: it lists its `name_field`, and its attach proposes the
  one `type` that enters the name and presses Save, as GNOME Text Editor's
  Save dialog does. An Open dialog of that shape gets no proposal.

- **A FeatherPad save-copy round task.** `ops/fresh_pair_round.py --task
  featherpad-save-copy` stages the save-copy task on FeatherPad, a Qt
  editor whose Save and Open dialogs are windows of their own. Its prompt
  is the save-copy prompt with FeatherPad named as the editor and one
  sentence more: "Closing the last tab keeps FeatherPad's window open." Of
  the first 25 DeepSeek runs, 4 avoided or guarded against closing the only
  tab, fearing the window would close with it. Its model-free control
  takes every key from the shortcut `find` shows for the menu item of that
  name, and each dialog from the `windows` row transient for the editor.
  Its scorer credits FeatherPad's own close, Ctrl+Shift+Q or File > Close,
  and not Ctrl+W, which does nothing there.

- **Hints name the application's own keyboard shortcuts.** The hints that
  say which key to press named GNOME Text Editor's keys: Ctrl+W to close
  the document before reading a saved file, and Ctrl+O and F10 for a
  control a click cannot reach. In FeatherPad, a Qt editor, Ctrl+W does
  nothing; it closes a document with Ctrl+Shift+Q. Qt and GTK 3 menu items
  publish their shortcuts through accessibility, and now a `find` match
  for such a menu item shows its `shortcut` in `observed`. The first
  attach's note on controls a click cannot reach names each one's key
  when a menu item of the same name publishes one. The reply that closes a
  save dialog names the application's own Close and Open keys, each with
  the menu item that lists it ("Ctrl+Shift+Q, the shortcut FeatherPad's own
  Close menu item lists"): told only "(Ctrl+Shift+Q)", 2 of 5 DeepSeek runs
  reasoned that it might quit FeatherPad and never closed the document. It
  now also comes when the save dialog was a window of its own, as
  FeatherPad's is. GTK 4 publishes no shortcuts, so GNOME Text Editor's
  hints are unchanged.

- **A `find` by role `text` that meets only labels names the document.**
  Role `text` is static text, AT-SPI's label; a document is an `edit`. In
  all fifteen DeepSeek dialog-recovery runs the first `find` asked for role
  `text` and met GNOME Text Editor's header labels, and one run reported
  the file-name label's ancestor chain as the text area's. When a `find`
  in the current window by role `text` alone, with or without `index`,
  meets only labels and the window holds exactly one `edit` on screen, its
  `next` is the `find` for that edit, and the reason names the edit's
  `node_id`, which `ancestor_path` and a `type` target take. A search by
  name, a window with two edits and a find behind a blocking modal are not
  redirected.

- **A `find` match names its `node_id`.** `find` returned a handle for
  each match but not the scene id that `ancestor_path`, `children_of` and
  a `target` take, so in five DeepSeek dialog-recovery runs every run
  first passed the handle to `ancestor_path`, was told `not_found`, and
  spent a `brief` call finding the id. Each match now carries its
  `node_id` beside the handle.

- **The dialog-recovery scorer judges a model run on the steps its task
  asks for.** It required three things the task never asks for, a second,
  capped `ancestor_path` call, an `observe` after each `recover` and a
  final `observe`, and it checked neither the edit nor the reported chain:
  five DeepSeek runs that did every step scored 0 of 5, while a run that
  skipped the edit could pass. A model run now passes when it fetched and
  reported the full ancestor chain of the text area, the node its applied
  `type` wrote into, `recover` dismissed both the dialog Ctrl+Shift+S
  opened and the prompt Ctrl+W raised (shown by the observations before
  and after it), the harness's own end-of-run read shows the document open
  with exactly the one line replaced, the source is unchanged and no other
  file appeared. The scripted control must meet those and still prove the
  contract checks. Re-scored offline, the five runs pass; of the five on
  `fd733c06`, one reported the chain of the header bar's file-name label
  and fails.

- **The Save dialog takes one call, and the reply that opens it names its
  attach.** In 90 DeepSeek save-copy runs every run typed the new name and
  clicked Save as two calls, a fifth also searched the dialog's rows and
  fields first, and 16 spent a call on `windows`, `find` or `observe`
  before attaching to the dialog. An action whose reply shows another
  process's modal dialog focused (the portal's Save or Open dialog) now
  offers that dialog's attach as `next`. Attaching to a save chooser
  offers `next: type` into its name field, submitting through its Save
  button: with the name and `mode` added, one call saves and closes the
  dialog. A save chooser's hint names that call instead of leading with
  the file rows. In 30 runs with these, the dialog took 2.6 calls from
  the Save As press to its closing instead of 3.9, and every run attached
  to it next; 23 completed, against 28 of the 30 before, the calls saved
  going to detours later in the task.

- **A closed save dialog says how to read the saved file.** In 9 of 90
  DeepSeek save-copy runs the model opened the saved copy while its tab
  was still open; GNOME Text Editor only switched to that tab, so the read
  showed the open buffer rather than the file as saved, and the run
  failed. When an action closes a save dialog the session was bound to,
  the reply's `next` now carries `then`: close the document after
  attaching (Ctrl+W), then open it again with Ctrl+O, clicking the file's
  row and the Open dialog's Open button. In 30 runs with a first wording
  that did not name Ctrl+O, no run opened the copy while its tab was open
  (4 in each of the three sets of 30 before), and 27 completed, against
  22 of the 30 before; 2 of the 3 failures closed the document and then
  tried the header bar's recent-files popover instead of the Open dialog.
  With Ctrl+O named, all 30 runs reopened the copy and 28 completed.

- **The attach reply says once what the pointer cannot do.** On WSLg's
  shared XWayland, a click on a control with no accessibility action falls
  back to the pointer and is refused, and the models learned this only
  from the refusal: the header-bar Open button was refused in 7 of 30
  DeepSeek save-copy runs before the model pressed Ctrl+O. The first attach
  of a session now names the window's controls of that kind in a
  `pointer_input_not_delivered` limitation, with the shortcuts to use
  instead. A window bound by its accessibility frame alone (a portal file
  dialog) is told once, as `no_pointer_route`, that double-click,
  right-click, drag, hover and `press_key` are refused there, and that a
  file dialog goes on by clicking the file's row and then its own Open or
  Save button: text typed into an Open dialog's fields opens nothing. In
  30 runs with the notices, no click or key was refused, against 16 in the
  30 before.

- **A save chooser names its name field.** The file-chooser hint said "type
  it into the name field" without saying which control that is, and a
  `find` for role `edit` in the dialog also met the hidden new-folder
  entry: 18 of 30 DeepSeek save-copy runs spent 29 calls finding the
  field. A save chooser with one field on screen now lists it as
  `name_field`, and the hint points there.

- **A text read that meets only labels points at the document.**
  `find {role: "text", read_text: true}` in GNOME Text Editor matched the
  header bar's labels, "Open" and the file name, never the document, which
  is an `edit` control. When no match is an `edit` and the window shows
  exactly one, the reply's `next` is that read: `find {query: {role:
  "edit"}, read_text: true}`.

- **A `click_target` with its query beside the type is read as that
  query.** `{"type": "click_target", "name": "Open", "role": "button"}` was
  refused with the corrected call shown back, and the model sent that call
  next: 10 times in 30 runs, a call each. The MCP server now dispatches it
  with those fields as `query` and says so in `request_read_as`; an
  ambiguous or absent control is still refused.

- **A DeepSeek lane's task states its token budget.** The task said
  "Maximum 45 tool calls", the proxy's limit, while the token cap stops a
  run long before that: at 500,000 tokens save-copy runs got 22 to 26
  requests, and their reasoning planned against the 45 ("The remaining
  budget is fine (used 18 calls)"). When the cap stops a run before the
  call limit, the task now says so: "Your budget is 500,000 tokens in
  total, enough for about 22 tool calls, and the run stops when it is
  spent". The scripted control and the OMP lanes still state the call
  limit, word for word as before.

- **The save-copy scorer reads a chord spelled `Control+w` as `ctrl+w`.**
  xdotool takes `Control` for `ctrl`, but the scorer knew only `ctrl+w`,
  `ctrl+o` and `ctrl+shift+s`, so a run that closed the buffer with
  `Control+w` (the window's title fell to "Text Editor"), reopened the
  copy with `Control+o` and reported it was scored as never closing. One
  run in each of the last three 30-run sets used that spelling; two of
  them were passes.

- **`goal` is described as optional, and `brief` says what it returns.**
  `goal` asked to be declared "once, before orienting", which made its
  opt-in ledger ride on nearly every reply. `brief` called itself cheap
  re-orientation, while its `navigation` reply is larger than most; it now
  names what each form returns and that `attach` and every action already
  return an observation.

- **`popup_closed` naming a dialog that closed is met.** Pressing Save in
  the portal's "Save a File" dialog with `expect: {popup_closed: "Save a
  File"}` reported `error` though the dialog closed and the file was saved,
  while `window_closed` for the same close was met. A dialog that closes
  is a window; `popup_closed` now also matches a closed window by its name.
  A typed clause such as `{type: "menu"}` still never matches a window,
  and a wrong title is still unmet.

- **A DeepSeek lane records when the model closed the session.** A
  successful `close` by the model sets `session_closed_by_model` in the
  lane's receipt, beside whatever status stopped it, so a run that closed
  and then hit the token cap says both. Whether the reply beside the close
  was the report is left to the task scorer.

- **The save-copy scorer counts every way a run reopened the copy, and
  needs the full contents.** A reopen now also counts when the file chooser
  was opened from the editor's Open menu ("Open New Document"), or when
  the editor was relaunched on the copy after the previous one closed (shown
  by the desktop inventory, or a Ctrl+W). What the editor showed is
  credited from the end-of-run native read, as before, or from the run's
  own read after the reopen, from a window titled with the copy and equal
  to the copy's bytes, so reading the copy and then opening the original
  no longer loses it (`copy_read_after_reopen`). A model's report must hold
  every line of the copy, not only the revised one; the model-free control
  still reports the revised line it found.

- **A control drawn as two nested same-named nodes is one match.** GTK4's
  file chooser shows each file as a table cell holding a table cell of the
  same name, so a `find` or `click_target` for a file name came back
  ambiguous and needed an `index`. When the matches include a node and its
  own descendant with the same role and name, the ancestor is dropped and
  the inner node is the match. Separate rows that share a name are not
  nested and stay ambiguous.

- **The save-copy scorer credits a copy selected by its scene id.** A lane
  that closed the buffer, selected the copy's chooser row by its id and
  pressed Open scored no reopen, because the scorer looked for the file name
  in the request. A selected id or handle now counts as the copy when the
  lane's own earlier replies listed it under that name; the Open must still
  land after it.

- **Agent replies are 9-14% smaller, with nothing derivable lost.** On the
  compact agent surface: a changed-target row drops the `id` that repeats
  its key, `bbox.right`/`bottom` (left + width, top + height), the suggested
  action's name and role when they repeat the row's, and state flags at their
  default (`enabled` rides only when false, every other flag only when true);
  `effects.counts` lists only non-zero counters; the ledger's `last_action`
  drops its echo of the call the reply answers; an error or capture refusal
  already sent this session is not resent when it comes back; dialog entries
  drop null fields and `present: true`, and a chooser's `how` hint is sent
  once per session. `observe {verbosity: full}` still returns every field.
  Measured on the three scripted control lanes, same calls: 77,127 → 66,592,
  33,175 → 30,136 and 52,185 → 44,747 reply bytes.

- **A refused launch-attach names the process it started.** When `attach`
  with `exe` launched an app and the attach's own observation was then
  refused, the reply said `launched_pid: null` while the app kept running,
  attached to nothing. The reply now carries `launched_pid`, reads
  `outcome: unknown`, and its message says that process is still running
  and not attached.

- **A real-model lane stops the editors it left behind.** After scoring, a
  lane of `ops/fresh_pair_round.py` now also stops any GNOME Text Editor
  started from its own private environment, such as one a model relaunched
  through `attach`, and records each in `verification.json` as
  `reaped_after_run`. One such editor outlived its lane and made the next two
  lanes refuse a dirty desktop.

- **A GTK4 popover counts as a popup.** GTK4 gives a menu button's popover
  no popup role: it is a panel added inside the button, which turns
  expanded while it shows. Clicking GNOME Text Editor's "Open" menu button
  reported `popups_opened: 0` while the popover's controls were listed. Such
  a panel is now a popup of type `popover`, anchored on the button that owns
  it, with its labelled controls as `items`, in `popups_opened`,
  `popups_closed`, the observation's `popups` and `expect: popup_opened`.

- **An unmet `dialog_opened` names the dialog that did open.** The check's
  actual was left out of the reply, which pointed at `effects`, and
  `effects` list only the attached window's own windows: when Ctrl+Shift+S
  opened the portal's "Save a File" and the expectation said "Save As", the
  reply read unmet with nothing to show a dialog was there. The check still
  reads unmet; its row now carries `opened`, the titles of the dialogs that
  opened from any process, or `[]` when none did.

- **A scene node id sent as `handle` is used as the target it names.** On
  `type` and `act`, a `handle` that is a scene node id, bare or written as
  `target:<id>`, with no `target` or `query` beside it, is used as that
  `target`, which is then checked against the current scene as usual. An
  empty handle (`""` or `"target:"`) sent beside a `query` is ignored. Each
  used to be refused, and the next call sent the same thing in the right
  field. The reply says how it read the request, in `request_read_as`. Any
  other handle is resolved or refused as before.

- **The attach reply leads with what targets will do.** When an `attach`
  binds a window whose controls will be refused as targets, its reply now
  opens with `status`, `attached`, `next` and `limitations`, and the
  limitation's first sentence says that `find`, `type` and `click` on this
  window are refused until `next` is taken.

- **A coordinate click is refused where it cannot land.** On WSLg's shared
  XWayland, pointer input sent through xdotool does not reach the window
  under it: GNOME Text Editor's header-bar Open button and a window's own
  close button both ignored such clicks while the reply said applied. Where
  the X server measures its clients' pids in another namespace (WSLg's
  signature), a coordinate click, including the fallback for a control that
  advertises no accessibility action, is now refused before anything is
  pressed, and the refusal names what works: a control with an action, or the
  application's keyboard shortcut.

- **A read-only search says its matches cannot be acted on, and how to get
  past that.** On a window whose ownership cannot be proven, a `find` with
  `scope: active_platform` still lists matches, each advising addressing it
  by query, and a `type` with that query was then refused. Its limitation
  now says that input by query is refused on this binding and carries the
  paired attach as `next`; the `find` refusal itself puts that route first.

- **A `click_target` with `name` or `role` beside its type shows the
  corrected request.** The error used to say only that `target` or `query`
  is required; it now shows the same fields inside `query`.

- **A reply says when the action closed the window you were attached to.**
  Clicking Save in a dialog attached by its accessibility frame closes the
  window the session reads through, yet the reply still described it as
  unchanged, so the next key chord was refused. When an `act` or `type`
  closes the attached window (proved by its leaving the accessibility
  registry), the reply now carries `bound_window_closed: true`, its window
  block reads `{"closed": true}`, and `next` offers the attach you held
  before, with that window's current title (a Save As renames it). Attaching
  it runs every usual check; nothing is attached for you. With no earlier
  attach, or when that window is gone, `next` points at `windows`.

- **The attach reply says when accessibility targets will be refused.** On
  displays where the X server cannot attribute windows to processes (WSLg's
  shared XWayland), an `attach {window_id}` used to answer success and the
  refusal only surfaced later, on a refused `find` or `act`. When the attach
  itself can already tell, its reply now carries one sentence saying targets
  will be refused and a concrete `next`: the paired attach
  `{window_id, atspi_root, atspi_path, mode}` built from the frame the tool's
  own observation lists - a suggestion the agent sends as its own attach
  call, never an automatic binding. With zero or several listed frames the
  route is named without values. The same `next` now rides the shortened
  ownership limitation on `find` and `act` refusals.

- **A saved file is verified by closing and reopening the document.** The
  `type` tool description now says: opening a file that is already open
  shows the open buffer, not the saved file. (Observed live: GNOME Text
  Editor, asked through its Open dialog to open the file already on screen,
  showed the existing buffer and did not reload from disk.)

- **`goal {}` reads back the whole ledger.** The goal tool's no-argument
  read now returns the full snapshot - goal, `calls_since_goal`,
  `last_action`, every `established` and `unverified` entry - and its tool
  description says so.

- **An operator's risk policy file.** `session`, `mcp` and `daemon` take
  `--risk-policy FILE`, a JSON file (`"schema": "vtcu.risk_policy/1"`) read
  once at start. `hold` lists controls by label, with `*` for any text, and
  optionally by role: an action that runs one is refused until an operator
  approves it, with `rule_id` `RULE_OPERATOR_HOLD`, though no word on the
  list marks it. `allow` lists controls by exact role and label: one is not
  held for a word in its name, for the whole session. A control in both is
  held. A file with anything not understood stops the session from
  starting. No tool takes the file in a request, and a request that carries
  its path or name is refused with `RULE_OPERATOR_POLICY_FILE` and cannot
  be approved.

### Changed

- **`find` lists matches in the window's own order.** Matches that rank
  alike went by scene id, so alphabetically: a table's column headers came
  back out of their columns' order, and the two shown were not the first
  two of the list beside them. They are now indexed, shown and listed in
  the order of the window's accessibility tree, and a `query.index` names
  the match at that place. A match with a name to read is shown before one
  without, so a row leads the screen text read inside it.

- **Agent replies and the tool catalog are smaller.** Every request a
  model sends carries the whole conversation and the catalog again. The
  agent catalog's wording is tightened, 24,286 bytes of descriptions and
  schemas down to 22,304, every rule it states kept; the workspace rule in
  `find` is named only where a workspace is served. Replies leave out what
  every reply repeated: an action through a handle no longer carries the
  whole revalidation receipt because the action itself moved the scene on,
  as the handle is re-proven at its next use; a search's per-window record
  drops its scene hash, read counters, generation and freshness, a null
  realization, an empty limitations list and, after its first time, the
  OCR install hint; an input receipt drops the router's note that it
  pressed no modifier it did not own; and a refused popup capture keeps its
  codes without the worker's error text.

- **`wait_delta` waits on an application that sends no events.** On a
  lane whose event stream is unavailable, an Avalonia application here, it
  answered at once: `status: "unavailable"`, one observation and a `next`
  naming `observe`. It now reads the window, each read an observation,
  until what it shows has changed since the session's last action and has
  stood still for `quiescence` (half a second at least), or until
  `timeout`. The reply carries `polled` (`reads`, `changed`, `settled`,
  `since`) and `appeared` (`total`, and the first twelve named controls by
  role and name, items of lists and grids first); `status` is `ok` for a
  change and `timeout` for none, and it is no longer `unavailable`. A wait
  uses up the scene it judged from: the next one waits for something new.
  A wait with events is unchanged.

- **An action that chooses an option and leaves its list showing names the
  call that closes it.** An option that publishes only `select`, as
  Avalonia's do, is chosen without its list closing, and the open list
  then stands in front of the window: later searches answered
  `inconclusive` and clicks `target_blocked`. The reply to such an action,
  or to a `select_option` that could not close its list, carries a `next`
  with the `collapse` on that combo box.

- **A role that no control has is read as the role the window gives such
  a control.** A scene names a role as the toolkit publishes it, and a
  `find` or an `act` by any other name for it matched nothing: an
  Avalonia grid publishes each row as one `table cell`, and searches for
  its rows as `row`, `table row`, `data item` or `cell` answered `absent`.
  When no control in the window has the role asked for, `row`, `table
  row`, `data item`, `data row` and `grid row` are read as `table row`,
  else `tree item`, else `table cell`; `cell` and `grid cell` as `table
  cell`; `table`, `grid` and `data grid` as whichever the window has; and
  `label` as `text`. A `find` says so in a `limitations` row with the code
  `role_read_as`, and each match carries the role it has. A role the
  window has is matched as before.

- **A query of `within` alone lists what the container holds.** It
  answered `absent` whatever it named. It now matches the container's
  table cells, rows, list items and tree items first, then its other
  controls and texts that have a name; `index` selects one. A container
  that is not in the window answers `inconclusive` with
  `target_inconclusive`, as it does in a query with a name or a role.

- **A `find` that is asked for a number of results lists them.** A search
  that matches several controls shows two of them and says how many there
  are, and `budget.max_results` did not change that: asked for 50, it
  showed two. Sent with the field it now also lists the rest of that many
  as `more_matches`, each row the `query.index` that selects it alone, its
  name, its role and its state, and with `read_text` its name whole where
  it was cut; matches with a name come before those without, and
  `matches_total` is the number that matched, where a search counted ten
  at most. `postcondition.enumeration` counts the rows as `listed` and
  names only the indexes neither shown nor listed. A search sent without
  the field answers as before.

- **The high-risk name check asks what a control is before it reads its
  name.** A click on a table cell, a text, a panel, a tab or an item of a
  plain list is no longer held for a word such as "privilege" or "drop" in
  what it shows: selecting a row runs nothing. On VulcansTrace Linux
  Edition a click on a findings row reading "Privilege Escalation" was
  refused and a user task stopped there. Buttons, menu items, check boxes,
  options of a combo box, a row or a panel that publishes an action, and
  any control whose role the scene does not know are held as before. A
  click on a button's caption or icon is now held as the button, where a
  caption with no risky word of its own passed. A name that a toolkit
  strings together from a group, as GTK names a menu button after its
  popover, is held at the command that carries the word, not at the button
  that opens the group. `hover`, `expand` and `collapse` are no longer held
  for the control's name; `focus` still is.

- **The high-risk name check holds seven more words and one phrase.**
  `erase`, `wipe`, `destroy`, `uninstall`, `install`, `revert`, `remediate`
  and `auto fix` (also spelled `autofix`) join the ten it had. Of 1,138
  commands in recorded scenes of six applications it now holds 12: on
  VulcansTrace Linux Edition "Install schedule cron job", "Uninstall
  schedule cron job", "Remediate it", "Remediate schedule finding" and
  "Batch auto-fix latest findings" beside its two delete buttons and
  "Remove threat intelligence"; on Mousepad "Revert" beside its two delete
  items; on FeatherPad "Delete". No control lane presses any of them.
  `clear`, `reset`, `close`, `replace`, `reload` and `approve` are left
  out: they are on calculator keys, filters and a task's own button, and
  would have held 127 of 6,451 recorded calls. `discard` and `overwrite`
  are left out too: they answer a question the application itself asks.

- **A risk refusal says which control and which word.** The verdict of a
  refused action now carries `target_role`, `target_kind` and `keyword`
  beside `target_name`, and its `reason` reads, for example, `The button
  "Delete schedule" is a command, and its name contains high-risk keyword
  'delete'`. A click on a button's caption names the button. When no
  observation holds the control, the role and kind are null and the reason
  is the earlier sentence. `approval_request` gains `scope`: `this exact
  action, one use`. The pending approval file an operator reads carries the
  role and the word too.

- **A query prefers a match on screen to one shown nowhere.** Between
  matches of equal strength, a control shown somewhere now outranks a
  `hidden` one, so in KCalc a `type`, `act` or `find` addressed by
  `{"role": "edit"}` reaches the edit on screen: a DeepSeek run's `type`
  was refused `ambiguous` between it and KCalc's hidden history edit, and
  the run named the edit in a second call. The hidden match is still
  listed after it, and a query only it matches still resolves to it.

- **`text_added` and `text_removed` read text that changes in place.**
  Text a shown control gains or drops now meets the clause, as text in a
  control that appears or vanishes did. Saving dropped the `*` from
  Mousepad's title, and Return turned KCalc's input line from `1234*5678`
  into the result, yet `text_removed: "*"` and both of KCalc's clauses
  answered `error`. An `act` or `perform` also reads the screen whole,
  since KCalc names its controls by their text and their ids move with it;
  a hidden control neither shows text nor hides it. An unmet text check
  names the text changes it saw under `changed`: five work-order approvals
  expected `text_added: "approved"` while the status went to `processing`,
  and each reply said only `met: false`.

- **A control shown nowhere is `hidden`, not `off_viewport`.** A control
  whose provider's state set holds neither SHOWING nor VISIBLE and whose
  box has no area, like the history edit KCalc keeps hidden beside its
  display, was listed by `find` as `off_viewport`, which offers a scroll
  that cannot reveal it, and offered by `brief` as a place to type, ahead
  of the edit on screen: two DeepSeek runs typed into it and ended. `find`
  now answers `hidden` for it, ranks it after a match in any other state,
  and a changed target's state carries `hidden`; `brief` no longer offers
  it. Its text still reads back with `find read_text`. A provider with a
  visibility verdict of its own, such as UIA, is read as before.

- **A query for a digit or an arithmetic symbol finds the button named for
  it in words.** KCalc names its buttons as a screen reader reads them,
  "One" and "Multiply", so a `click_target` on `"1"` tied the hidden 1/x,
  C1 and x·10^y buttons, whose names contain "1", and offered them as
  picks, and `"×"` matched nothing. A query that is a digit or one of
  `+ - − * × / ÷ = . %` now also matches a control named with its word
  (Windows Calculator's "Plus" and "Multiply by" too), above names that
  only contain it and below a label that is the symbol itself.

- **An `invoke_menu_item` without `path` shows the call it meant.** A model
  addressed Mousepad's File > Save As... as it would a control, `query:
  {name: "Save As...", role: "menu item"}`, and was told only "requires
  'path' or 'value'"; it left the menu for another route. The refusal now
  names the fields this action does not read, here `query`, and shows the
  call with the label it gave as the `path`: `{"type": "invoke_menu_item",
  "path": ["Save As..."]}`. Given no label, it shows an example. The advice
  for a type that resolves to `invoke_menu_item`, such as `menu`, says what
  it reads in the same words.

- **A GTK 3 menu item with no shortcut is refused naming its menu path.**
  GTK 3 publishes each item's menu path with its key binding: Mousepad's
  Toolbar, which has no shortcut, publishes Alt+V and then t, and those two
  presses toggled it. The refusal of such an item now names that path, and
  its reply proposes the first key as `next` and names the rest, where it
  used to name F10 and the arrow keys and propose nothing. The path is named
  only when every letter in it reaches one item of its menu and the menu bar
  is showing; otherwise the refusal still names the menu bar's keys, now
  with `repeat` for the arrow keys.

- **A GTK 3 menu item is activated only from the keyboard.** Its
  accessibility action runs the item's handler inside the accessibility
  call, as a button's does: Mousepad's File > Save As... opened the Save
  dialog that way, and Mousepad froze once the dialog was dismissed. On a
  binding with a native window, `click`, `click_target`, `activate`,
  `toggle` and `invoke_menu_item` refuse a GTK 3 menu item with
  `menu_item_keyboard_only` before anything is sent; `invoke_menu_item`
  opens none of the path's menus first. The refusal names the shortcut the
  item publishes, which the reply proposes as `next`, or else the menu
  bar's keys (F10, the arrow keys, Return). Mousepad's toggles read as
  plain menu items, so they are refused alike. A combo box's options, a
  frame bound through accessibility alone, and other toolkits keep the
  accessibility action.

- **A GTK 3 button is pressed with its keyboard focus and Space.** A
  GTK 3 push button's accessibility action runs its handler inside the
  accessibility call, and a dialog the handler opens that way froze
  Mousepad for good once the dialog was dismissed (9 of 9 tries). On a
  binding with a native window, `click`, `click_target`, `activate` and a
  `type` or `fill_form` submit button now give a GTK 3 push button keyboard
  focus, read it back as focused, and press Space; the same dialog then
  closed with Mousepad still answering (3 of 3). A GTK 3 button that is not
  showing, like those of Mousepad's hidden toolbar, or that cannot take
  keyboard focus is refused with `button_not_pressable` before anything is
  sent, and the reply proposes the shortcut the application publishes for
  the menu item of the same name. A frame bound through accessibility
  alone, such as the portal's Save dialog, has no key route and keeps the
  accessibility action. A request that presses a button admits Space and
  no other key for it.

- **`type` says the editor decides a replaced text's final newline.** Its
  description said that `replace: true` with a trailing newline saves a
  second newline in GtkSourceView editors; Mousepad, built on GtkSourceView,
  saves the text as typed, so a copy typed without its final newline lost
  it. It now says that GNOME Text Editor adds one on save while others save
  the text as typed, and that the match form is byte-exact.

- **`windows` offers the paired attach when a window has one frame.** On
  this display an attach by `window_id` alone cannot target controls, so
  its reply suggested the window's accessibility frame and the agent
  attached again: in 75 of 90 DeepSeek save-copy runs the first three
  calls were `windows`, that attach and the paired one, and the extra
  attach cost about 31,000 tokens a run. When exactly one frame carries a
  listed window's process id and title, and its address and title select
  no other frame, the row's `attach` object now names that frame beside
  the `window_id`, so passing it unchanged binds both halves in one call.
  The pairing is still not proven, and the attach reply still says so.
  Two frames or windows that could pair, or an inventory that missed an
  application, leave the `window_id` alone. The federated Windows-and-WSLg
  surface rebuilds its rows and still offers the `window_id` alone.

- **The task exit bar asks for one passing model lane.** Its provider
  breadth gate, which needed passing lanes from two model companies, is
  retired: the real-model lane is DeepSeek alone, so no task could clear
  it. The bar is now `vtcu.task_exit_bar/6`, the gate is
  `agent_lane_passes`, and `capabilities` describes the bar that way.

- **A `type` that submits answers in about a kilobyte less.** Its submit
  stage ran as a bare action and kept the closed dialog's every removed
  control and text, where `act` at the same verbosity reports counts and
  the closed windows; it also restated the call's postcondition and a
  settled execution receipt. In 30 DeepSeek save-copy runs the reply that
  saved averaged 5.2 KB against 3.2 KB for a plain `type`. The stage now
  reports its effects as `act` does at that verbosity, the call's own
  postcondition is the one verdict, and a settled stage receipt is
  dropped as the call's is; an unresolved one stays. In the next 30 runs
  that reply averaged 3.7 KB, and 28 completed, against 23 before.

- **A click refused for the pointer names the control and why.** The
  refusal said only that coordinate clicks do not reach windows on this
  display, and offered `click_target`, the call that had just fallen back
  to the pointer. It now names the control, says it advertises no
  accessibility action, and points to the application's keyboard shortcut;
  for a text field that refuses focus it points to `type`, and for a row to
  `select_row`.

- **The ledger rides as deltas.** Once an `established`/`unverified` entry
  has reached the agent, later replies no longer resend the whole list: they
  carry `established_new`/`unverified_new` with only the entries earned
  since, and the first delta names `goal {}` as the route to the whole
  ledger.

- **A resolved handle revalidation no longer ships its match dump.** The
  ~1.4 KB receipt rode on every `type`/`act` that revalidated a handle
  successfully; the agent surface now replaces it with a one-line pointer
  to the session trace on the first call and drops it afterwards. A
  revalidation that was invalidated mid-flight or whose recovery superseded
  the caller's expectation still ships whole.

- **A dialog is no longer listed twice in one reply.** When an external
  modal is also in `observation.dialogs`, the dialogs row keeps the facts
  (purpose, `how` hint, buttons), absorbs the external row's unique fields
  plus an `external: true` marker, and the duplicate `external_modals` row
  goes. External modals with no dialogs twin stay listed.

- **A chooser's path bar stays out of the compact dialog row.** The path-bar
  segment buttons (~half of a ~2 KB file-chooser entry) are omitted from
  compact replies, declared inline per row (`path_bar_buttons_omitted`);
  the file rows, the `how` hint and the Open/Save/Cancel buttons stay.
  Button rows now carry a `toggle` marker for toggle buttons, which is how
  the bar is recognized.

- **The unchanged-window pointer is not defeated by provenance fields.**
  The once-per-session unchanged-identity pointer now compares the window's
  decision facts (id, title, focus, modality, geometry, pids) instead of
  the whole block, so an `act` after an `attach` no longer resends ~410 B
  because `generation` exists on one copy and `pid_source` on the other.
  A change of title, identity, focus or modal state still sends the block
  whole, and the first pointer names `observe {verbosity: full}` as the
  whole-read route.

- **Full reads return what compact replies shorten.** `observe` with
  `verbosity: full` now skips the window pointer, the dialog merging, the
  chooser path-bar trim and the dialog button caps: it returns the window,
  dialogs and external modals exactly as the session saw them.

- **`find` can return a matched control's full text (`read_text`).** An
  editor's accessible name is cut off at roughly 80 characters, so an
  agent could not read what a document says. `find` with `read_text: true`
  now reads the match's full text through the provider's Text interface as
  a plain read - no `mode`, no grant, no focus, no input - capped at
  16 KB with `text_truncated` and `text_total` when the control holds
  more, and `text_error` when the match has no readable text, is not in
  the retained scene, or lives in another window (attach that window to
  read it). Unproven window ownership refuses exactly as any other
  current-window read. Measured live on this host: on the paired binding
  the editor reported a 78-character accessible name while `read_text`
  returned the whole 230-character document; the one byte the read does
  not return is the file's single trailing-newline byte, which GTK's Text
  interface never reports.

- **A file chooser says how to pick a file.** A dialog entry whose
  `purpose` is `file_chooser` now carries `how`: pick the row by name,
  click it, then Open or Save; type a new name into the name field. A
  model in the portal Open dialog had pressed Ctrl+L, which a chooser
  bound as a frame refuses.

- **`press_key` with a capital letter in a chord presses the letter key.**
  `Ctrl+W` reached the X server as Ctrl+Shift+W, because xdotool reads a
  capital letter as its shifted key: GNOME Text Editor kept its tab open
  while the reply said applied. In a chord the letter is now the plain key;
  Shift is pressed only when the chord names it. A bare capital letter is
  unchanged.

- **`find read_text` on an empty document returns `""`.** The reply check
  rejected an empty text as malformed, so reading a new, empty tab failed.

- **`expect: dialog_opened` sees a dialog another process opens.** Ctrl+Shift+S
  in GNOME Text Editor opens the portal's "Save a File", which belongs to
  another process, so the editor's effects never listed it and the check
  read unmet while the dialog was on screen. An `act` that expects a dialog
  now also counts a modal dialog that appeared anywhere during the action.

- **An expectation result says where its actual values are.** Agent replies
  leave each check's actual value out because it repeats the `effects`
  block; `actuals_omitted: true` is now `actuals_in: "effects"` (or
  `"session trace"` when the reply carries no effects).

- **A `type` or `fill_form` whose submit stage failed now says so.** The
  reply carried only "command failed with status 'error'" while the real
  reason sat inside the `submit` block. A failed submit now becomes the
  reply's `error` with the stage's own code and message, and for a button
  submit carries a `next` that clicks the button itself (the text is
  already entered).

### Removed

- **The OMP launcher for Qwen and GLM, and its counterfactual replay.**
  `ops/omp_cold_agent.py`, its extension and `ops/counterfactual_lane.py`
  had not run since DeepSeek became the real-model lane. The round runner
  no longer starts the launcher or reads its logs, and `capabilities` no
  longer lists the `counterfactual_replay` surface.

- **The round runner's `claude` command-line route.**
  `ops/fresh_pair_round.py` now runs the model-free control and the
  DeepSeek lane only, and refuses any other `--model` with
  `model_unsupported` before it stages anything.

### Fixed

- **A `select_option` sent to an option of an open dropdown chooses it.**
  Sent to the option rather than to its combo box, it was dispatched on
  the option as on a combo box: its expansion click landed on the option
  and chose it, and the reply said `outcome: unknown` with `terminal:
  true`, which a round's stop gate takes as the end of the run. It is now
  carried out as `select_option` on the option's combo box, with the
  option's name as the value where it names none, and the reply says so in
  `carried_out_as`. One whose value names another option is sent as it
  is, and the backend now refuses a `select_option` on an option before
  any input.

- **An action refused after the window was read again names itself as
  the next call.** After a change sent with `observe: false`, the next
  action is admitted against the unread scene and reads the window again
  before it is sent; where the change moved its control, as text moves
  VulcansTrace's Run button, the worker refused the action for presenting
  the control where it is now, and the reply named nothing. It now names
  the same action as `next`, which is admitted against that reading.

- **A handle's action refused while a dropdown's list is open names the
  way past it.** While a list is open an action by handle on a control
  outside it is refused (`target_blocked`), and the reply named nothing.
  Where that list is the one thing in the way, it now names, on the combo
  box whose list it is, the same action by the handle's query, and on any
  other control the combo box's `collapse`, after which the handle's
  action is admitted. With a dialog in the way it names nothing, as
  before.

- **A `select_row` that selects no row says why.** Where the row walk
  finds no row, as for a VulcansTrace Linux Edition finding, which is one
  cell in no row, `select_row` falls back to an OCR route that an attached
  surface refuses, and the reply carried only that refusal,
  `attached_visual_input_unavailable`. It now answers `row_not_selected`,
  with the lookup's reason first, and for an item addressed by itself names
  the `click_target` that selects it.

- **A click on an option of an open dropdown closes its list.** An option
  that offers only `select`, as Avalonia's do, was chosen with its list left
  in front of the window: the reply named the combo box's `collapse`, and a
  click sent with `expect: {popup_closed: {}}` answered `error`. Such a
  click is now carried out as `select_option` on its combo box, which
  chooses the option and closes the list, and the reply says so in
  `carried_out_as`. An option that shares its name with another, one clicked
  by handle, and one that offers a click of its own are clicked as before.

- **A handle read before the scene changed still acts on its control.**
  Every action reads a new scene, and a handle from `find` taken before one
  was refused at its next use as drifted (`scene_revision_drift`), even
  when nothing about its control had changed. Such a handle is now
  re-proven on the current scene: it is honored when its query lands on the
  very control it was found on, the same AT-SPI object at the same position
  under the same ancestors, and the reply says so in
  `handle_revalidation.reproven`, with both revisions. Anything else is
  refused as before, and so is a control whose provider names no object
  instance, as on Windows.

- **An action on a control that offers no action of its own is carried
  out.** A `click_target` or `hover` on such a control, a finding's row in
  VulcansTrace Linux Edition or a place in a GTK file chooser's sidebar, was
  refused before it ran: "the node its grant bound at admission carries no
  AT-SPI position the worker can re-prove". The control's position is now
  bound with it, and the worker proves the node there as for any other. A
  `select_row` or `select_cell` that names no `where` is no longer refused
  for presenting `where={}`.

- **An option of an open dropdown is one match.** While an Avalonia
  dropdown is open each option is in the scene twice, under the combo box
  and in the popup, and both nodes are read from the same accessible
  object. A `find` or a click by its name and role answered `ambiguous`
  between the option and itself. Matches read from one accessible object
  are now one, the node in the popup.

- **`select_option` closes the list it opened.** Where an option's own
  action selects it and leaves the list showing, the tool pressed Escape,
  which a `select_option` grant does not admit: the key was refused, the
  list stayed open, and the result said `+popup_open`. The list is now
  closed with the combo box's own collapse action (`+collapse`); Escape is
  pressed only where the combo box publishes none.

- **A `find` whose reply is too small for its two matches says so.** With a
  `budget.max_bytes` that the two matches of a capped search did not fit,
  the reply kept the count of the capped search beside another verdict,
  which its own contract refuses, and the search answered `error`. It
  answers `inconclusive` with `result_limit_reached`.

- **The agent's tool catalog is back under its size limit.** The change
  that added `full_name` to `find` took the descriptions and schemas of
  the 14 agent tools to 24,390 bytes, 90 over the limit that
  `tests/test_tool_description_budget.py` holds them to, and the full
  lane was not run on it. `read_text` is now described once, in the tool's
  description and no longer in its schema as well: 24,288 bytes.

- **The test lanes no longer take the login's accessibility bus when run
  with no `DISPLAY`.** `scripts/run_test_pyramid.sh` runs its tests under
  `dbus-run-session`, and the accessibility bus such a session starts is
  named after `DISPLAY`. With none it took `at-spi/bus` in the login's
  runtime directory, replaced that socket file and removed it on the way
  out, after which no new program could find the login's accessibility bus
  and `windows` answered `accessibility_inventory_failed` until the bus was
  restarted. A run with no `DISPLAY` now gets a runtime directory of its
  own, removed when it ends.

- **The `vtle-open-finding` control presses the High row whichever rows a
  search shows.** A search that shows several rows gives no handle for
  them, and VulcansTrace Linux Edition's Findings table changes its order
  from run to run, so the control passed only where the High finding was
  the row read alone. It now reads that row alone for its handle.

- **A navigation brief names the window the session is attached to.**
  `brief {navigation}` gave, as `workspace.attachment`, the known window
  that reads focused, else the first present one in id order, whichever
  window was bound. Where no window reads focused, as under Xvfb, a session
  attached to an application's main window was told it was attached to a
  window the application's closed file dialog had left behind, and
  `blocker` was judged against that window. The attachment is now the
  bound window, and what blocks is judged against it. A session whose
  bound window has no identity to go by is still given the focused window,
  else the first present one.

- **A dialog window titled like the window that opened it is described by
  what it holds, and `recover` says how to dismiss it.** An Avalonia
  message window ("Evidence bundle saved.", one OK button) is a window of
  its own with the main window's title. On a window attached with its
  frame it was placed on the main window by that title, so `dialogs` gave
  it the main window's text and buttons; `recover` left it open and said
  nothing more, and naming it sent Escape, which that window does not
  take. Its own frame is now read with the bound window when its box is
  that of exactly one window transient for it, so `dialogs` gives its
  message and its buttons, and `find` reaches its OK button. A window is
  placed on a scene root by its title only when no other listed window
  carries that title and nothing else was placed on that root. `recover`
  carries a `next`: for a window it left because the session had already
  seen it, `recover {window_id}`; for a named window Escape did not close,
  `recover {window_id, close: true}`. The press that `find` and `brief`
  propose for a button of such a dialog expects the dialog's own node gone;
  it expected a control named by the title gone, which the main window
  still is, and a press that closed the dialog was answered `error`.

- **A navigation brief keeps the tabs and what is selected.** `brief
  {navigation}` cut its landmarks from the end of a list that is in byte
  order, which puts the selected rows and the tabs last: on an application
  with a row of tabs the selected tab was always the first landmark left
  out, and the other tabs followed. A brief that must shrink now gives up
  first the commands, fields and list or menu items that are not in view,
  then plain commands, then the window's own row, then items of a list, a
  tree or a menu and links, then fields, then pages and tabs, and what is
  selected last. A landmark that is not in view says `offscreen: true`: a
  file dialog's closed combo boxes carry dozens of options, and its
  buttons are now kept ahead of them. A `max_bytes` the caller names is
  the size the brief is cut to, up to 16384; it used to be cut at 6144
  whatever was asked, and with none named it still is. The
  `omitted_for_budget` limitation says
  which groups of landmarks were left out, and when the cut was for size,
  that a larger `navigation.max_bytes` returns more. `workspace.page` names
  the selected tab, where it named the first tab by name that was not
  selected.

- **Text that needs the keyboard no longer takes the frame out of a paired
  attach.** Before `type` with `submit: {key}`, `real_focus: true` or an
  append enters its text, the window is brought forward. That was done with
  `switch_window`, which selects a window and adopts it from scratch, and
  on a window attached with its accessibility frame the adoption cleared
  the frame. The focus request that followed was refused ("its recipient
  field atspi_root=None does not match what grant ... bound"), the reply
  was `error` with `terminal: true`, and the session was left bound to the
  window alone. It happened whenever the window did not read as active,
  which under Xvfb with no window manager is always. The Linux backend now
  brings its bound window forward without selecting it, so the binding is
  untouched, and it refuses when the window's id has come to name a window
  of another process.

- **A submit button that the call's own text moved is pressed.** `type`
  with `submit: {button}` binds the button when the call is admitted, with
  the bounds it has then. In an application whose form grows with its text,
  the button had moved by the time it was clicked, the click presented its
  new bounds, and the worker refused it: the text was entered, the reply
  was `error` and told the agent to click the button itself. The submit
  click of `type` and `fill_form` now presents the locators the grant
  fixed when the button is the same object at the same place in the tree.
  The worker still proves that object there, and once an effect of the
  same grant has applied it no longer reads a bound node's moved bounds as
  a stale binding. A button the text renamed or replaced is refused as
  before. That refusal used to name the button's name, which the grant
  admits; it now names the field that differs.

- **`find` for a control behind a popup says which popup, and a tooltip is
  in nobody's way.** With any popup in the scene, `find` for a control of
  the window answered `inconclusive` with no limitation, named no popup,
  and advised `compositor_windows`, the route for a name that was not
  found. A tooltip no longer counts against the window: the control is
  `visible` and `next` clicks it. Behind a menu, a dropdown or a popup of
  unknown kind the answer stays `inconclusive`, with a `popup_blocks_target`
  limitation carrying the popup's id, kind and items, and `next` pressing
  Escape when the window is proved to have the keyboard, else a
  `popup_recovery_unsupported` limitation naming what is missing.
  `compositor_windows` is advised only when the name matched nothing. An
  Avalonia tooltip is one popup of type `tooltip`, no longer an `unknown`
  popup holding a second one.

- **A window its application hid is no longer listed as open.** GTK hides
  a file chooser that Cancel closed and leaves its X window behind,
  unmapped and still typed a modal dialog. On an Avalonia application with
  GTK's chooser, `windows` went on listing the dialog as open and modal,
  beside a never-mapped window titled after the process; `find` on the
  main window then answered `inconclusive`, and the Cancel click's
  `window_closed: {}` check was judged unmet, so the call answered
  `error`. A window that is unmapped, and that no window manager holds as
  minimized or on another desktop, is now left out of a process's windows.
  An action that hides the window the session is bound to answers `ok`
  with `bound_window_closed: true`, `window_closed` met, and `next`
  offering the attach held before it. A minimized window is still listed,
  and so is one whose state cannot be read.

- **An Avalonia menu, flyout or dropdown is part of the window that opened
  it.** Avalonia draws a popup on an X11 window with no type and publishes
  its content as a second frame of the application, `PopupRoot`. The scene
  held the surface and none of its content: `popups` said `"type":
  "unknown"` with "no AT-SPI" and no owner, `find` for a menu item answered
  `inconclusive`, and only the keyboard reached the items. Such a frame is
  now read with the bound window when its box is that of exactly one
  mapped override-redirect window of the process. `popups` gives it as
  `menu` or `dropdown` with its items and its owner window, `find` answers
  `visible` for an item, and a click on the item by name or by handle
  lands. Another window of the application stays out of the scene, as
  before. `invoke_menu_item` does not read the frame yet.

- **A `wait_delta` with `since_revision` judges its check from that
  revision, or says what it could not judge.** A check sent with
  `since_revision` was judged against the scene the session held when the
  call arrived. A run clicked Approve, read the window five times, then sent
  `wait_delta` with the click's revision and `text_added: {}`: the reply
  listed the text change in its events and answered `timeout`, unmet. The
  session now keeps the last 8 scenes it replaced, one per revision, and
  judges the check against the scene that stood at `since_revision`, so an
  `observe` or an `act` between the action and the wait no longer hides the
  change. A `find` that reads the window afresh, or a move to another
  window, starts the kept scenes over, because ids do not continue across
  either. When no scene as old as `since_revision` is held, the check is
  judged from the oldest one that is. What that scene saw happen stands: a
  clause naming it is met, and a `null` clause is unmet. A clause it saw
  nothing for is answered `met: null` with `unjudged: true` and the revision
  it was judged from; a wait left with only such rows answers
  `inconclusive`, no longer `timeout`, and its events list what changed.

- **Input aimed at a control shown nowhere is refused, and ends nothing.**
  A `type`, a click of any kind or a `focus` aimed at a `hidden` control,
  one its provider lists as neither showing nor visible with a box of no
  area, is now refused `not_applied` before anything is sent, naming the
  control; a refused `type` lists the controls on screen that take text
  under `editable_candidates`. Two DeepSeek KCalc runs typed into the
  history edit KCalc keeps hidden beside its display and ended there: the
  scroll meant to reveal it was left unresolved, and once that answer read
  as a declined scroll, the focus after it was, Qt answering the grab True
  while the edit never read back focused. Either reply was terminal, and
  the round refused every later call, `close` included. One run had first
  written into the edit directly: the write read back and was answered
  applied while KCalc's display stayed empty.

- **A focus on a control that cannot take focus is refused, and ends
  nothing.** A DeepSeek work-order run sent `focus` to the fixture's
  confirmation text, whose state set lists no FOCUSABLE: GrabFocus raised
  an AT-SPI error after it was sent, which reads as possibly applied, so the
  reply was terminal and the round refused the run's every later call,
  `close` included. Such a focus is now refused `not_applied` before
  anything is sent, naming the control; a `type` that only prepares its own
  direct write skips the grab and writes as before.

- **A scroll aimed at a control turns the wheel there.** An `act` scroll
  addressed by a query or a target id reached the backend as the raw id,
  which both backends handed to a `click_target` method none of them has:
  a DeepSeek work-order run's scroll of the order list answered `error`,
  "'LinuxBackend' object has no attribute 'click_target'", and nothing
  scrolled. The id now resolves to its control, as every other semantic
  action's does, and the wheel turns at that control's centre.

- **A scroll a Qt application answers it has no object for no longer ends
  the run.** Before typing with focus, `type` asks AT-SPI to scroll an
  off-viewport control into view. Qt 6 answers a method it does not
  implement, `ScrollTo` among them, with `No such object path` naming the
  control's own path, as it would for an object it no longer has. In KCalc
  that answer was reported `unknown` and `terminal: true` though nothing had
  scrolled or been typed, and a round's stop gate then refused every later
  call. That exact answer now means no handler ran: the scroll is declined,
  `not_applied`, and `type` goes on to focus and the write; the scroll bar's
  value write reads it the same way. The same text naming any other object
  path still leaves the scroll unresolved.

- **`press_key` presses a character such as `*` on Linux.** xdotool takes
  keysym names only, so `{"type": "press_key", "key": "*"}` was refused with
  `xdotool_bad_keystroke`: in KCalc a model's multiply never happened, and
  the digits pressed after it ran together into 1234. A printable character
  is now pressed as its keysym, `*` as `asterisk` and the last `+` of
  `ctrl++` as `plus`, as Windows already pressed it, and the key the
  request admitted is compared in that same naming.

- **The private GNOME compositor's input module loads on Python 3.11.**
  `mutter_visual.py` used an f-string form that only Python 3.12 parses, so
  on Python 3.11, the oldest the package supports, importing it raised
  `SyntaxError`. A fast test now keeps every module under `src/` to source
  Python 3.11 parses; the floor stays 3.11 because the Windows companion
  runs this code on CPython 3.11.

- **An unmet window, dialog or popup check says what did happen.** Such a
  check's row names what of its kind opened or closed (`[]` when nothing
  did), a `null` one adds that `{}` expects one, and an unmet
  `window_opened` names the dialogs other windows opened with the
  `dialog_opened` clause that reads them: Mousepad's Save As is a window of
  its own, and `window_opened: "Save"` answered `error` naming only the
  chooser inside it.

- **A click on a tab with no accessibility action is refused with an
  account, not an internal error.** Mousepad's tabs list no Action
  interface, and asking one for its actions failed; the click was labelled
  `unknown` though nothing was sent, the reply was an internal error
  ("postcondition: terminal is True for outcome 'unknown' ..."), and a
  harness that stops on an unknown mutation then refused every later input
  call. Such a tab now has no action, so where the pointer does not reach
  the window its click is refused saying nothing was clicked and which tab
  is selected, and `next` proposes the key the application lists for its
  Previous Tab or Next Tab menu item, with `repeat` for the tabs between
  (Ctrl+Prior in Mousepad). Any failure before something was sent now reads
  `not_applied`.

- **`invoke_menu_item` finds Mousepad's menu items.** Mousepad pads its
  menu items' names to make room for their keys ("Save As...      "), and
  the path, like the scene, names them without the padding, so
  `invoke_menu_item ["File", "Save As..."]` opened the File menu and then
  answered `Menu item not found`. A path segment now matches a name without
  the padding around it.

- **A `null` expectation means nothing of that kind.** `expect:
  {dialog_opened: null}`, which a model added to a Mousepad save to say "no
  further dialog", was read as a substring that names nothing and could
  never hold, so the save answered `error` with the copy written. A clause
  whose value is `null` now holds when nothing of its kind happened: no
  dialog opened, no window closed, no control added, and so on for every
  opened, closed, added and removed clause. The agent schema lists `null`
  for them.

- **A `find` in Mousepad's Save dialog reads the dialog.** GTK 3 nests a
  chooser widget, with a file chooser's role, inside the dialog, and the
  scene lists it as a dialog of its own. Bound by the dialog's window and
  frame, as its attach has offered since the Save As fix below, the
  binding could not prove that widget part of itself, so every `find` there
  answered `inconclusive` with `blocker_inconclusive`, a find for the name
  field by its own name too, and a handle from such a find was refused
  `target_blocked`. A dialog listed under the frame a paired binding pins
  is now read as part of the bound window, as it already was on a binding
  to the frame alone.

- **A dialog near the screen's top-left corner is read where it is.**
  GTK 3 reports the screen position of Mousepad's Save dialog with its
  shadow included. Placed near the corner, the dialog's frame then sat at
  (-32, 37), close enough to the origin to pass for a window-local
  position, and every control inside it was read 32 pixels right and 37
  pixels up of where it is. The one-call save its attach proposed was then
  refused with `bound node continuity failed`. A frame is now read as
  window-local only when its provider's window-local position for it
  agrees.

- **A Save dialog that is a window of its own is reached by its attach.**
  Mousepad's Save As reply listed its chooser with "type it into
  name_field" and the field's id, though the binding there refuses every
  target, and offered the dialog's frame alone as a window "outside this
  binding", though the observation had followed the dialog's window. In 3
  of 5 DeepSeek runs the next call was that `type`, refused with a code and
  a path and nothing else. On such a binding a chooser now says to attach
  the dialog first and lists no id, the reply offers the dialog's paired
  attach, and a refused target says why and to take the attach `next`
  names.

- **An application launched again is bound again.** Mousepad quits when
  its last tab closes. Started again with `attach {exe, arguments}`, its
  new window held the number of the window the session had seen
  destroyed, and the attach was refused as stale with advice to start a
  new session, which a model cannot do mid-task. A launch now binds the
  window its own process owns; a bare `window_id` for such a number is
  still refused.

- **The reply that closes an application's last window says it quit.**
  Pressing Ctrl+W on Mousepad's only tab quit it, and the reply offered
  the attach of its Save dialog, closed long before. An earlier attach is
  now offered only while its window stands; when none does and the closed
  window's application shows no window any more, the reply says it quit
  and how to launch it again with `attach {exe, arguments}`. `windows` no
  longer lists the gone window from memory, untitled.

- **An unmapped popup window is not listed as open.** Mousepad's Save As
  reply listed a dropdown labeled "Mousepad" that had just opened: a GTK 3
  combo box's popup window, created unmapped. A window of a popup type now
  carries its map state, and an unmapped one is not listed.

- **A find for "Open" names the "Open..." menu item.** In Mousepad a find
  for the menu item "Open" answered ambiguous between OpenCL and OpenGL
  Shading Language, its File menu's "Open..." past the two matches shown. A
  label that differs from the name only by a trailing ellipsis now
  outranks labels that merely contain the name, and a label equal to it
  still outranks both.

- **The save-copy scorer reads a row clicked by the `node_id` its `find`
  named.** A GNOME run clicked the copy's row in the Open dialog by the
  `node_id` its `find` match carried, pressed Open and read the copy; the
  scorer read a find match for its `handle` only and scored the run as
  never reopening it. Re-scored, it passes.

- **A dialog opened again keeps its buttons' ids, each naming its own
  label.** Ids are carried from one read to the next by place, and a
  place is relative to the window a scene was read from. When FeatherPad's
  editor was read after its Open dialog, two nameless buttons took the
  dialog's `tree:open:3` and `tree:cancel`, and the next Open dialog took
  them back crosswise: it listed `tree:cancel` labeled "Open", and a model
  that trusted the id pressed Cancel. A read that follows another window's
  now takes an id only on a shared label, automation id or native window,
  and an id minted from a label never passes to a node without that label.

- **Closing the dialog a call is bound to meets `window_closed`.** When a
  call closed the window it was bound to, such as FeatherPad's Save dialog
  attached by its window, the observation after it was refused because the
  window was gone. The effects then listed nothing closed, so a model's
  `expect: {window_closed: "Save as..."}` or `popup_closed` for that dialog
  was judged unmet and the reply said `error`, though the file was saved:
  6 calls in 4 of 5 DeepSeek runs. Once a fresh read proves the bound window
  gone, the effects list it as closed. An inconclusive read still claims
  nothing.

- **A disabled menu no longer reads as one that just opened.** The walk
  read only the states on its list, so a node whose provider answered
  with none of them read as unanswered and counted as visible. After
  FeatherPad closed its last document it disables its Encoding submenu,
  whose popup then answers only RESIZABLE, and the reply of that close
  listed the popup as a menu that had just opened, with nothing on screen;
  4 of 5 DeepSeek runs spent a call pressing Escape. Such an answer is now
  kept, so a node it does not call SHOWING reads as not showing. A node
  whose provider answers nothing still counts as visible.

- **The save-copy scorer reads Return as confirming the Open dialog.** Two
  FeatherPad runs typed the copy's path into the Open dialog and submitted
  it with the Return key; the dialog opened the copy, but the scorer knew
  only `enter` as a confirming key and scored both as never reopening it.
  Re-scored, one of them passes.

- **A dialog attached twice no longer offers itself once it closes.** A
  FeatherPad run attached the Save dialog by its window, then took the
  paired attach it was offered. When Save closed the dialog, the reply
  offered the attach held just before, the closed dialog's own, where the
  editor was the window to go back to. The reply now offers the latest
  earlier attach that names another window.

- **A dialog that is a window of its own is offered its own frame.** On a
  binding to FeatherPad's Save or Open dialog (Qt, a window of its own), a
  refused `find` or `type` suggested pairing the dialog's window with the
  editor's main frame, the one role-`window` frame listed, which would aim
  every target at the editor while keys went to the dialog. The suggestion
  now names the listed frame that carries the bound window's title, or the
  application's only frame, and none when no listed frame is the window's
  own.

- **Closing a dialog bound by its own window points back to the window
  before it.** After Save or Open closed FeatherPad's dialog, bound by its
  window id, the reply's observation was refused as stale, told the agent
  to start a new session, and offered no way back to the editor, which was
  still open. The reply now says `bound_window_closed` and offers the
  attach held before the dialog as `next`, as it already did for a portal
  dialog bound by its frame.

- **A paired binding stays paired when the surface comes back to its
  window.** Selecting the bound window again clears the accessibility frame
  paired beside it. `recover` already put the frame back; two other ways
  back did not. Observation follows a dialog that is a window of its own,
  as GTK 3 and Qt draw them, and returns to its owner once it closes; and
  an `act` `dismiss_dialog` that names a window ends on the bound window
  again, whether it visited a dialog window or named the bound window to
  dismiss an alert inside it. Each left the binding native-only without
  saying so: the act's own observation read the whole application, and the
  next `find` or `type` was refused. The frame now comes back on every
  return, before the window is read.

- **`recover` no longer lists a dialog that closed as remaining.** The
  portal's Save dialog reads as two dialogs, its window and the file
  chooser widget inside it. With `max_dismiss: 1`, `recover` pressed Cancel
  for the widget, which closed the window, and still answered
  `recovered: false` with the dialog itself in `remaining`, beside an
  observation showing the window closed and no dialog: 2 of 20 DeepSeek
  dialog-recovery runs met it. A dialog `recover` did not press is now left
  out of `remaining`, marked `gone`, when the bound window left the
  accessibility registry with the press or a fresh read of the window no
  longer shows it.

- **`ancestor_path` answers `not_found` for an id the scene does not
  hold.** It answered `ok` with an empty chain, the answer a root gets, so
  a DeepSeek run that passed a `find` handle as `node_id` was told its node
  had no ancestors. `children_of` already answered `not_found`.

- **`recover` leaves a paired binding paired.** Dismissing an in-window
  prompt such as "Save Changes?" activates its host window before the
  Escape, and that activation adopted the window again, which cleared the
  accessibility frame paired beside it. The binding came back native-only
  without the reply saying so, and the next `find` was refused
  (`window_ownership_ambiguous`): in five DeepSeek dialog-recovery runs,
  every run spent two calls taking the paired attach again. Each return to
  the bound window during `recover` now puts the frame back as it was.

- **A wrapped attach object is named again when the request carries
  `mode`.** Since the attached-window-closed change, a second list of
  attach fields, kept for a later `next`, took the first list's name, so
  the check for a `windows` row's `attach` object wrapped under a key read
  `mode` as a selector. Every agent call names `mode`, so a wrapped object
  got "No target was supplied" instead of the flat-fields correction. The
  two lists have their own names again.

- **A coordinate click with no grant is refused before it touches the
  display.** The WSLg pointer check read the X server before the click's
  admission, so a click no grant covered opened an X connection before it
  was refused. The admission now comes first.

- **A submit button named `{name, role}` is bound at admission.** The
  Save a File dialog refused it: the grant admitted only the typed text
  field, and the submit click arrived with the button's locators, which
  nothing admitted ("it presents role='button', which grant ... did not
  admit"). A `{name, role}` submit button now binds the node it names
  when the retained scene holds it; one it cannot name yet (an entry that
  renames its own submit button) stays a plain selector tuple, and its
  dispatch then presents only the button's own semantic fields so the
  worker resolves it - enriched locators would refuse there.

- **A click by target id no longer refuses on a nameless selector.** On
  controls whose retained selector carries an automation id and no name
  (every button of the portal Save dialog), the click by target id was
  refused with "it presents name=None ... (the field is omitted from the
  request)". A reference binding is a list of alternative spellings of
  ONE node, and the omission check demanded the union of all spellings'
  fields on the wire; it now accepts one complete spelling (the same
  rule the discriminator check follows), so the retained selector alone
  executes while a dispatch that drops the addressing entirely still
  refuses.

- **The mismatch refusal speaks plainly.** The worker's material-mismatch
  refusal embedded the grant id and internal vocabulary ("a grant
  authorizes the admitted material operation, not a family of effects or
  a pool of values"). It now names the mismatched field and the way
  forward - "address the target exactly the way it was admitted, or
  re-observe and admit the request again" - with no grant id in the text.

### Added

- **One attach can hold the native window and the accessibility frame at
  the same time (paired binding).** On this display a native window
  binding answers key chords but refuses every accessibility target
  (`window_ownership_ambiguous`), and a frame binding takes targets but
  has no keyboard route - so a model had to re-attach for each half
  (measured: 6 of 19 requests on one real run). `attach` now accepts
  `window_id` together with `atspi_root` + `atspi_path`: key chords and
  native reads go to the native X11 window, and accessibility targeting
  (`type`, `find`, `act` targets, the observe tree) goes to exactly the
  listed frame, as a frame binding always scoped it. The pairing is the
  agent's choice from the addresses an observation published; the tool
  never pairs by title on its own, and the attach reply carries a
  `frame_pair_unproven` limitation saying the frame is not proven to be
  the native window. A half address (one frame coordinate without the
  other), a malformed one, or the pairing on a platform that publishes no
  frame addresses is refused before anything binds. The ownership refusal
  on a plain native binding now also names the route: when the retained
  attach observation lists exactly one role-`window` frame with an
  address, its `next` carries that concrete attach (this window's id plus
  the listed address) labeled a suggestion, not a proof; with zero or
  several listed frames it names nothing. The frame-attach advice and the
  frame `press_key` refusal point at the paired attach instead of the
  attach-again dance, and the scripted save-copy control lane drives the
  whole save-copy-and-reopen route on one paired binding (measured on
  this host: 30 tool calls before, 29 after).

### Added

- **An operator can approve a refused high-risk action.** A
  `risk_policy_blocked` reply for a high-risk action now carries
  `approval_request` (`id`, `expires_in`, `how`), and the session records
  what it refused under `<output>/approvals/`. The new command
  `python -m src approve --output DIR` lists what is waiting, and
  `python -m src approve ID --output DIR` approves one exact action for one
  use (`--ttl`, default 300 s). The same call sent again is then admitted;
  the one after it is refused again. Until now nothing could issue an
  approval, so every such action stayed refused. A prohibited action carries
  no `approval_request`, and text that runs the `approve` command or names
  the grant folder is itself prohibited, so the tool cannot type its own
  approval. The `approval_token` parameter is unchanged.

### Changed

- **The tool list is a third smaller.** The 14 tool descriptions and their
  parameter notes are sent with every model request; they went from 34,909
  to 23,076 bytes (about 9,000 to 6,000 tokens). What each tool accepts is
  unchanged; the text says each fact once, in fewer words.

- **A refused key chord on a frame binding names the route that works.**
  On a frame binding (`attach` with `atspi_root`/`atspi_path`), `press_key`
  is refused because there is no keyboard route. The refusal, and the
  frame-attach advice that leads there, now say to attach the window's
  native `window_id` for the chord and the frame again for accessibility
  targets. Before, they pointed only at clicking the menu, which fails
  where menu items have no accessible names, as in GNOME Text Editor.

- **Tool replies carry each fact once.** Every reply is re-sent to the
  model on each later request, so repeated and duplicated bytes were paid
  for again on every turn. The agent surface now states a fact exactly
  once: `trace_entry` (which restated the refusal, the input receipt and
  the error), the causal event stream, the action echo, the `enter` receipt's
  input frame and the projection receipt are gone; an authorization receipt
  keeps its decision, mode, route, denial, effects summary and uncertainty
  but drops grant ids and bookkeeping; a settled execution receipt is
  dropped because the postcondition already says the outcome (an
  unconfirmed invocation or unresolved effect still keeps it); a wait keeps
  its events but not the watcher's transport internals; scene deltas,
  summaries, timing, input state, timestamps and budget receipts are
  diagnostics and stay off the agent surface (the session trace and run
  journal keep everything). Facts that are identical to the previous
  reply are not repeated: the retained-artifacts note, an unchanged window
  identity (later replies carry an `identity_unchanged` pointer), an
  unchanged capture refusal and its error echo, and the ledger's goal text
  and unchanged established/unverified lists - each is sent again the
  moment it changes. Bounds are declared inline (`..._truncated`,
  `..._total`). Text blocks and the JSON-RPC envelope serialize with
  compact JSON separators. Measured on the scripted control lanes:
  save-copy 5,699 → 2,889 bytes per call, work-order 3,736 → 2,051,
  dialog-recovery 4,503 → 2,240 (run-to-run dialog content varies by a few
  percent).

- **Learned selectors are kept in the user's state directory.** The default
  for `--selector-memory` is now `$XDG_STATE_HOME/vtcu/selectors/`, else
  `~/.local/state/vtcu/selectors/`, instead of `state/selectors/` under the
  folder the tool was started in. `run` uses the same default. Stores left
  under an old `state/selectors/` are not moved; pass that folder to
  `--selector-memory` to keep using them.

### Fixed

- **A refused action no longer reads back from history as applied.** The
  run journal recorded every `risk_policy_blocked` and
  `resource_policy_blocked` reply as `applied`, so `history` with
  `request_status` reported, for example, a refused `sudo rm -rf ...` as
  applied. Such a reply is now `not_applied`, unless something was measured
  as dispatched.
- **An action that landed is no longer reported as an error because its
  selector could not be saved.** Started from a folder it could not write,
  such as `/`, a targeted `act` or `type` did its work and then answered
  `ok: false` with a `PermissionError`. The result now stands, and the reply
  carries a `warning` naming the store that could not be written.
- **A recursive `rm` is refused however its flag is spelled.** Only `-r`,
  `-rf`, `-Rf` and `-r -f` were recognised, so `rm -fr build`,
  `rm -rfv build`, `rm --recursive build` and even `rm -fr /tmp/x` were let
  through. Every spelling now gets the same verdict: approval needed on a
  relative path, refused outright on an absolute one.

### Repository reset

- **One development line.** `main` is the only branch. The earlier
  `vtcu-dev` and `vtcu-integration` lines are merged into it.
- **Test runner.** `./scripts/run_test_pyramid.sh` has two modes, `fast` and
  `full`. The `archive` mode and the pytest option `--verification-lane` are
  removed. `full` writes its accounting report to
  `state/test-pyramid/full-<time>-<pid>.json` (schema
  `vtcu.test_verification/2`: one row per collected test, no lane fields).
  `fast` is one serial run; its parallel wave and `VT_FAST_TEST_WORKERS`
  are removed. Both modes run their tests on a session bus the runner starts
  (`dbus-run-session`), not on the desktop's, so a lane no longer leaves
  open descriptors in the desktop's GTK 3 applications.
- **Self-test.** A repair hint's `reference` now names a command
  (`python -m src capabilities`, `python -m src doctor --self-test --json`)
  where it used to name a document. Check reasons no longer cite documents.
- **Capabilities.** The `evidence` list of a capability row names the test
  or script that exercises it; plans and the old changelog are no longer
  listed. The six Windows claims (the Windows UIA cell, the three activation
  surfaces, the Windows+WSLg mission and agent navigation) now report
  `development_evidence` / `E1 contract` where they reported `qualified` /
  `E3 live`: their live results were recorded on earlier builds and nothing
  in the repository re-runs them. Each lists the contract tests that cover
  it, and its first limitation says so. The headless Windows (UIA) cell is
  no longer listed: its only evidence was a smoke script that exercised a
  tree walker the tool itself never called. The headless Linux cell now
  lists `scripts/gtk_xvfb_cell.sh`, which drives the bundled GTK4 fixture
  with the tool, and its limitation text says so.
- **`qualify` command removed.** Its Windows subjects (`wpf`,
  `win32-classic`, the activation surfaces) and its registration and receipt
  validators imported scripts the wheel never shipped, and accepted only one
  earlier companion build. Its `self-test` subject is
  `python -m src doctor --self-test`. `windows-topology` still validates the
  snapshot it writes.
- **Modules removed from the package.** Nothing the tool runs imported
  them: `src.flags`, `src.replay_harness`, `src.schemas.version` (it
  imported the test tree, so it could not load from an installed wheel),
  `src.selector_strategy`, `src.selector_strategy_windows`,
  `src.discover.linux_atspi_walker`, `src.discover.win_uia_walker` and
  `src.backends.linux.reuse_matrix`. Selector resolution is unchanged; it
  lives in the backends and the scene.
- **Functions removed from the package.** Only tests called them:
  `list_window_refs` on both backends (`list_windows` and `resolve_window`
  are unchanged), `src.vision.find_all_visual`,
  `RegionProposal.from_legacy`, `src.backends.roles.is_selectable`,
  the history helpers `compare_fingerprints`, `node_to_locator`,
  `match_locator`, `iter_all_events` and `HistoryIndex.incremental_append`,
  the display helpers `DisplayOutput.logical_bounds`,
  `DisplayModel.output_containing`, `primary_output` and `is_stale`,
  `CoordinateReceipt.resolved_point_int` and `frame_point_to_desktop`,
  `CaptureBroker.record_mss_recovery`, the Linux backend's
  `_refresh_window_id`, the nested cell's `restart_portal`,
  `restart_compositor` and `simulate_stream_loss`, and the portal client's
  `connect_to_eis` and `eis_fd`. No command, tool or session request
  reached any of them.
- **Environment variables.** `VTCU_ATSPI_WORKER` and
  `VTCU_ENABLE_WORKER_TEST_OPS` are documented as internal. The "flag
  registry" is gone; it never changed what the tool did.
- **CI workflow removed.** `flake-drift` ran test modules that no longer
  exist.
- **Benchmark runner.** `src.bench.run_benchmark` sends a task's setup
  actions and its plan through the session's `process()` entry point with
  `mode: "best_effort"`. It used to call `act()` and `perform()` directly,
  which a real session refuses because no operation grant is in force; only
  test doubles could run it. A session passed to the runner must provide
  `process()`.
- **Scripts removed.** `scripts/ci.sh` and `scripts/capture_baselines.sh`
  called commands that do not exist (`manifest-gen`, `inventory-bridge`,
  `e2e-run`); `scripts/host_truthfulness.sh` and
  `scripts/host_truthfulness_full.sh` imported a module that does not
  exist; `scripts/mine_selector_map.py` wrote a file nothing reads;
  `scripts/slash_audit/` audited the VulcansTrace application's own slash
  commands; `scripts/l9_live_safety_proof.py` repeated `tests/safety`
  against a hand-made scene. `scripts/nested_gnome_cell.py` duplicated
  `python -m src nested-wayland-cell`, which stays.
- **Live checks removed.** The Windows document smoke
  (`ops/installed_document_smoke.py` and its two helpers) ran three probe
  scripts that are not in the repository. The three run scripts under
  `examples/vulcanstrace_app/` used pixel routes the tool refuses on an
  attached window, with absolute paths to files outside the repository.
  `tests/test_a11y_contract_live.py` checked the VulcansTrace application's
  own control names, and `launch_vulcans.sh` served only those.
- **Lane fixture and pin file.** `ops/real_agent_fixture.py` builds the
  work-order queue only: its `visual` and `drift` modes, which nothing
  started, and its `--mode` option are gone. `ops/pinned_baseline.json` is
  no longer in git; `ops/check_pinned_baseline.py` writes it from the pin
  manifest. `ops/l6_substrate_probe.sh` opens its window on the Xvfb display
  it starts, not on the desktop. `scripts/gtk_xvfb_cell.sh` first prints
  which `src` package it runs; `VTCU_CELL_PYTHON` points it at an installed
  wheel.
- **`STATUS.md`.** One page says what works, what does not, and the test
  for each. `scripts/check_status.py` fails when it names a path or test
  that is gone; the fast lane runs it first.
- **CI.** `.github/workflows/ci.yml` runs the fast lane on every push to
  `main` and on pull requests. The fast lane needs a session D-Bus; in a
  shell without one it runs under `dbus-run-session`. The install procedure
  now lists `build-essential`, which building the native helpers needs.
- **Removed from the repository:** the historical test lane and the frozen
  campaign scripts it ran, the citation gate, recorded run data under
  `state/`, the archived plans, the release-contract and owner-decision
  records, and the previous changelog and known-issues files. Also the
  tables that lived in the test tree and only tested themselves (schema
  catalog, retention classes, navigation metrics, the visual gate), the
  probes and catalog of the VulcansTrace test application, and the headless
  smoke that walked that application with a one-off script.

### Fixed

- **The high-risk name check follows the control, not the request's
  wording.** It read a name only from `query.name` or a `target` id, so the
  same `Delete ...` control was clicked without approval through a query by
  part of its name, by role and index or by id, a plain `name` or
  `automation_id`, coordinates, `click_text`, or a menu path. The session
  now checks the name of the control the action resolves to in its latest
  observation, and every name the request carries. A point on a harmless
  control, or on nothing the observation names, still clicks. `run` and
  `act` print the `approve` command for a blocked action. Not covered:
  before any observation (and in `run`) a point or an opaque id passes, and
  a key press goes to whatever has focus.
- **High-risk target names match on whole words.** The safety classifier
  refused any action on a control whose name contained `delete`, `remove`,
  `drop`, `purge`, `format`, `sudo` or `privilege` anywhere, so controls
  named `Information`, `Dropdown menu`, `Reformat` and `Removed items` were
  blocked as `risk_policy_blocked`. A keyword now has to stand as a whole
  word (two-word keywords as adjacent words). Punctuation, digits, an
  underscore and a capital inside the name each end a word, so `Delete…`,
  `delete_rule` and `DeleteRule` are still blocked, as is `Format painter`.
- **An append lands at the end of the value, and is verified there.** `type`
  with `replace: false` (and the `enter_text` action with `replace: false`)
  typed at the caret, wherever it had been left, and reported the result
  verified when the text appeared anywhere in the value: on a GTK 4.22 field
  holding `with-key`, appending `-more` produced `-morewith-key` with
  `verified: true`. On Linux the caret is now sent to the end with
  `ctrl+End` before the text is typed, and the result is verified against
  the value read before it: the control must read back as that value
  followed by the text. Anything else is reported with outcome `unknown`
  and names both values. The grant of an append admits the `ctrl+End`
  chord; a replacement's grant does not.
- **Text entry that needs keyboard focus works on GTK 4.22 controls that are
  already in view.** The `run` script action `enter_text`, the session
  `type` command with `submit: {"key": ...}` or `replace: false`, and the
  `scroll_into_view` action all asked the control to scroll into view first.
  GTK 4.22 answers that request with an error, so each stopped with outcome
  `unknown` before any text was written. A control whose extents already lie
  inside its window and every ancestor is no longer asked to scroll:
  `scroll_into_view` answers `noop:already_in_view` and nothing is sent. A
  control that is not proved in view is handled as before.
- **A refused `select_row` names its own refusal again.** On an attached
  session, when the accessibility route refused a row selection (for example
  a protected-scope refusal, `protected_selection:<reason>`), the reply
  named the visual fallback's refusal instead
  (`attached_visual_input_unavailable`, "use a supported accessibility
  action"). Nothing was dispatched in either case; only the stated reason
  was wrong. The native refusal is now the one reported.
