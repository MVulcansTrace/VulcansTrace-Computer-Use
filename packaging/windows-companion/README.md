# VulcansTrace Windows Companion Package

This archive installs the native Windows half of a federated VulcansTrace
desktop session for the current user. It does not require elevation, edit
`PATH`, install a service, or open a network listener.

From an extracted package in PowerShell:

```powershell
.\install.ps1
```

The default installation root is
`%LOCALAPPDATA%\VulcansTrace\VTCU\companion`. The installer verifies every
manifest size and SHA-256 plus exact file-set closure before staging the
application. Installation is confined below the per-user VulcansTrace root and
refuses reparse-point paths. It creates a regular CPython 3.11 virtual
environment and installs the pinned companion requirements. `-Upgrade`
performs a staged replacement with rollback.

For an already-qualified Python environment:

```powershell
.\install.ps1 -PythonPath C:\path\to\python.exe -SkipDependencies
```

`-SkipDependencies` is accepted only with that explicit, already-qualified
Python path; it never creates an empty environment and labels it ready.

An installation is receipted only after the installed companion has started.
Before `install-receipt.json` is left in place the installer:

- identifies the interpreter the receipt names: regular (not free-threaded)
  CPython 3.11 on Windows, answering as the path it was given;
- imports the modules a session starts from, under that interpreter;
- compares the installed application with the manifest, file by file;
- starts the installed companion the way a federated session starts it and
  completes a handshake that can have no desktop effect (`ready`, `hello`,
  `status`, `close`) at the manifest's protocol, requiring the companion that
  answers to report this installation's application root, manifest digest,
  version and receipt;
- requires exit status 0 and no process of that companion left running.

If any of these fails the installer exits non-zero with the reason and the
companion's last error lines, removes the new installation together with its
receipt, and puts a replaced installation back. `-StartupTimeoutSeconds`
(default 90) bounds the whole handshake. An installer that is itself killed
between placing the installation and finishing the check cannot roll back;
remove that installation with `uninstall.ps1`.

The check shows that the companion starts and speaks its protocol. It attaches
to, observes and operates no window, and it is not a qualification of Windows
control.

The resulting `install-receipt.json` gives WSL the exact `python` and
`app_root` values to use with `session --federate-windows --windows-python`
and `--windows-repo`. `vtcu-companion.cmd` is a native diagnostic launcher: it
runs the installed application's `session` command over standard input and
output, and the installer's startup check does not run it.

Removal is separately receipted and confined to the per-user VulcansTrace
root:

```powershell
.\uninstall.ps1
```
