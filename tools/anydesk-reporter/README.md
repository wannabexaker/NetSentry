# AnyDesk reporter: who uses AnyDesk on this PC

A small program for a Windows PC that NetSentry has no key for, such as a laptop. It
tells NetSentry, over Tailscale only, whether AnyDesk is open here and who is connected.
Installed or portable AnyDesk, both work.

It runs in your own account without administrator rights, listens on nothing, and takes
no commands. It never starts, stops or changes AnyDesk, and it can see nothing in
NetSentry.

## Before you start

- NetSentry 0.49.0 or newer with the plugins `anydesk` and `connected_apps`, and its
  read service of the same version ([set-up](../../docs/CONNECTED_APPS.md#set-up-once)).
- Tailscale on this PC, signed in as the same user as NetSentry's host.
- The folders `tools/anydesk-reporter`, `tools/pc-agent` and `tools/common` of this
  repository, next to each other.

## Install

1. In Telegram: `/integrations` -> **Add** -> **AnyDesk on another PC** -> **Get the code**.
2. Here, in the Windows account that uses AnyDesk: right-click `install.ps1` ->
   **Run with PowerShell**. Not as administrator. If Windows refuses to run scripts:

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\install.ps1
   ```

3. Type the code. The window finds NetSentry's machine by itself; if it cannot, it asks
   for the name that Telegram shows.
4. The window and Telegram now show a number. Tap **Allow** if it is the same.

Nothing is written on this PC before you tap Allow. `/anydesk` shows the PC within a
minute. Run `install.ps1` again to update the program or to connect it again.

## What it sends

A report when something changes, and every 5 minutes: AnyDesk open or closed, its
version, who is connected, the last 20 sessions, and whether allow-list and passwords
are set. Never a password, a hash of one, a key, a file or a network address. The format
is in [CONNECTED_APPS.md](../../docs/CONNECTED_APPS.md#reporting).

## What is on this PC

The folder `%LOCALAPPDATA%\NetSentry\anydesk-reporter`, open to you, Windows and
administrators only:

| File | What it is |
|---|---|
| `reporter.ps1`, `pc-agent.ps1`, `uninstall.ps1`, `window.ps1` | The program. [`pc-agent.ps1`](../pc-agent/README.md#anydesk) is the unmodified script that reads AnyDesk's files; here only its reading part is used |
| `connection.dat` | Address, port and token, encrypted by Windows for your account |
| `anydesk.key` | Key of the settings' fingerprint; never sent |
| `reporter.log` | What happened, without ids, names, addresses or tokens; 64 KB, one older copy |
| `running.lock`, `stop` | One at a time; asks it to end |

And the task `NetSentry AnyDesk reporter`. It starts the program when you sign in, and
again within 5 minutes if it ended.

## Remove

Run `uninstall.ps1`, here or in the folder above: the task, the token and the files go.
Then remove the PC in Telegram: `/integrations` -> **AnyDesk on** this PC ->
**Connection** -> **Remove**. If the PC is lost, removing it in Telegram is enough: its
token is refused from then on.

## When it does not work

| What you see | What to do |
|---|---|
| `/anydesk`: no news since ... | The PC sleeps, is off, or Tailscale is not connected |
| A message "online, but silent" | Look in `reporter.log`. Sign in to Windows if nobody is; start the task, or run `install.ps1` again |
| `reporter.log`: 401 | NetSentry no longer knows this PC. Run `install.ps1` with a new code |
| `reporter.log`: 403 | Paused in Telegram, or Tailscale here is signed in as someone else |

## Limits

- It runs while you are signed in to Windows, and watches this account's AnyDesk.
- Any program in your account can stop it or use its token to send false reports about
  this PC. It cannot do more with it.
- It only sees a program called `AnyDesk.exe`, and AnyDesk does not document its log: an
  update can make the answer "not known".
- It only reports. AnyDesk's allow-list and two-factor login are what keep others out.
