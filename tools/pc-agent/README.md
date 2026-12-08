# pc-agent: what NetSentry may do on a Windows PC

`pc-agent.ps1` is the only program NetSentry's key can run on the PC. NetSentry
connects with ssh and asks for one action by name; the script compares the
request, whole, against a fixed list and refuses anything else (exit code 64).
No shell, no other port forward, and no file copy except `backup put`.

| Action | What it does | Answer |
|---|---|---|
| `status` | Up-time, logged-on user, RAM, disk C, GPU, game, models, services | one JSON object |
| `summary` | AI Mission Control's own summary (`Get-MissionControlSummary`, 0.5.0+): VRAM/RAM, loaded model, game, services, pages with links, last action — read-only | one JSON object |
| `share <page> on\|off` | Shares one AI Mission Control page over Tailscale Serve (tailnet only), or stops. `<page>` = the page id lower-cased, other characters as `-` (e.g. `hermes-dashboard`); only pages on AI Mission Control's own list are accepted | the summary after the change |
| `mc svc <service> start\|stop\|restart` | Starts/stops/restarts one service AI Mission Control shows (not a remote one), through its own `Invoke-TrackedAction` (Source = netsentry) | the summary after it |
| `mc all start\|stop` | AI Mission Control's Start all / Stop all (Stop all also unloads the model, freeing the GPU) | the summary after it |
| `mc load <model key>` / `mc unload` | Loads one installed LM Studio model (others are unloaded first; 30–90 s) / unloads | the summary after it |
| `mc use <service> <model key>` | Switches an agent (not `lmstudio`) to another installed model: saves its config and restarts it if it runs | the summary after it |
| `mc game on\|off` | Game mode: free the GPU when a game starts | the summary after it |
| `mc open <service>` | Starts an agent (its page comes up with it) and shares its pages on Tailscale — the link works at once | the summary after it |
| `mc close <service>` | Stops sharing an agent's pages, then stops it | the summary after it |
| `mc models` | Read-only: installed models with their size, the models each agent may use, whether game mode is on | `{"Models":[{"Key","SizeMB"}],"Agents":{id:[keys]},"GameAutoFree"}` |
| `start <id>` / `stop <id>` | Starts/stops one service through your launcher module | `{"ok","id","running","reported","reason"?}` |
| `free-vram` | Asks the launcher to free graphics memory | `{"ok","gpu"}` |
| `anydesk status` | Read-only: AnyDesk on or off, who is connected, the last 20 sessions, protection settings | see [AnyDesk](#anydesk) |
| `anydesk off 30` / `anydesk off 120` | Sets up a one-time task that starts AnyDesk again after 30 / 120 minutes, checks it, then stops the service | `{"ok","reason","running","off_until","left","session_left"}` |
| `anydesk on` | Starts the service, checks it, then removes the task | the same |
| `backup put <bytes> <sha256>` | Takes one encrypted copy of NetSentry's backup from standard input and keeps it | see [Backup copies](#backup-copies) |
| `backup list` | Read-only: how many copies there are; time, size and hash of the newest | `{"ok","count","newest":{"time","size","sha256"}}` |
| `sleep` / `hibernate` | Answers `{"ok":true}`, then the PC sleeps (the connection drops) | |
| `shutdown` / `restart` | Happens in 15 s | `{"ok":true,"in_seconds":15}` |
| `cancel` | Aborts a pending shutdown/restart | `{"ok":true}` |

In the `mc …` actions a service matches `[a-z0-9_-]{1,32}`. A model key is up to
120 letters, digits and `. _ / @ -` (`qwen/qwen3-8b@q4_k_m`), without `..` and not
starting with `-` or `/`. Both are only compared against the lists AI Mission
Control itself produces (`Get-ShownServices`, `Get-ModelCatalogCached`); what is
handed on comes from those lists, never from the request. An unknown name is
refused like any other action (exit 64). A failed action still answers with the
summary — its `LastAction` says `failed` and why.

### AnyDesk

The script never calls `AnyDesk.exe` and never writes an AnyDesk file. It reads:

- `AppData\Roaming\AnyDesk\ad.trace` of every local profile (sessions),
- `C:\ProgramData\AnyDesk\connection_trace.txt` (how a visitor was let in),
- a few keys of `system.conf` and `service.conf` there (protection settings),
- Windows' lists of services, processes and connections.

It reads at most the last 2 MB of a log, follows no links and returns no line as it
is. The answer (times in UTC, `null` = not known):

```json
{"schema":"netsentry.anydesk/1","time":"2026-12-07T12:00:00Z",
 "install":"service","version":"9.8.1","signer_ok":true,
 "running":true,"online":true,"off_until":null,"processes":3,
 "trace":"ok","unexplained":null,
 "active":[{"dir":"in","peer":"100200300","alias":"","since":"2026-12-07T11:48:02Z","auth":"token"}],
 "recent":[{"dir":"in","peer":"100200300","alias":"","start":"2026-12-06T09:00:00Z","end":"2026-12-06T09:15:00Z","auth":"user"}],
 "settings":{"acl":true,"acl_count":2,"interactive":"default","direct":"default",
             "password_profiles":["_unattended_access"],"fingerprint":"<hmac>"}}
```

- `active` is `[]` only when the log can be read and no process could be a visitor.
  `unexplained` is `backend` when a visitor's process runs that no log line
  explains, `other` for an AnyDesk process the script does not know.
- `install`: `service`, `portable`, `none`. `trace`: `ok`, `missing`, `unreadable`,
  `unfamiliar`. `auth`: `user`, `password`, `token`.
- `fingerprint` is an HMAC-SHA256 over the sensitive settings. Its key,
  `anydesk.key`, is made on first use in the script's folder and stays there. If you
  delete it, NetSentry reports one change of the settings.
- `reason` after `off` or `on`: `no_service`, `disabled`, `no_task` (nothing was
  stopped), `not_stopped` (started again), `not_started`. `left` counts the AnyDesk
  processes that still run, `session_left` says if one of them may hold a session.

The task is called `NetSentry AnyDesk on` and runs `sc.exe start AnyDesk` as SYSTEM.
These actions need a login with administrator rights.

[tools/anydesk-reporter](../anydesk-reporter/README.md) uses an unmodified copy of this
script on PCs NetSentry has no key for. It only calls the functions that read, for its
own account and without administrator rights.

### Backup copies

The PC keeps the copies and cannot open them: they are encrypted for a key that is not here.
**No action reads, renames or deletes one.**

`backup put` reads lines of Base64 from standard input until it has exactly that many bytes
(`powershell.exe` cannot hand a script raw bytes), writes them into a temporary file, checks the hash and that it
begins like an `age` file, and only then gives it its name, `netsentry-<UTC time>.age`, from
the PC's own clock. Windows itself deletes the temporary file when the script ends in any
other way. The answer is `{"ok":true,"reason":null,"size","sha256"}` or
`{"ok":false,"reason"}`:

| `reason` | Why |
|---|---|
| `today` | There is one from today (UTC). One a day is taken |
| `too_large`, `disk_full` | Over `$BackupMaxMB`, or less than `$BackupKeepFreeGB` would stay free |
| `cut_off`, `too_slow` | The connection ended, sent nothing for 60 s, or took over 30 minutes |
| `hash`, `not_age` | Not what was announced, or not an encrypted file |
| `busy` | Another one is arriving |
| `clock` | The newest copy is from the future: check the PC's clock |
| `folder`, `not_written` | The folder is a link or cannot be closed to others; Windows could not write |

After each new copy the script tidies by itself. It keeps the newest 8, everything younger
than 30 days, and the first copy of each of the last 13 months that have one. So a host that
was taken over can add one useless file a day, but cannot push the good ones out.

Settings, in the block at the top: `$BackupFolder` (`C:\ProgramData\NetSentry\backups`, must
be on an NTFS disk), `$BackupMaxMB` (512), `$BackupKeepFreeGB` (10). A block from before
0.50.0 works too: these values are then used.

The folder is made on first use, for Administrators and SYSTEM only, and rights added later
are taken away again at the next copy. The login needs administrator rights for this. To
open a copy: [tools/backup-key](../backup-key/README.md).

The same key may open exactly one local forward, to `127.0.0.1:1234` on the PC
(LM Studio's OpenAI-compatible server), so NetSentry can use the model.

## Install

Everything below runs in an **elevated** PowerShell on the PC. It assumes
OpenSSH Server is installed and key-only (`PasswordAuthentication no` in
`C:\ProgramData\ssh\sshd_config`).

1. **A folder only administrators can change.** The script runs with the
   rights of the account NetSentry logs in as; if anyone else could edit it,
   they could make it do anything.

   ```powershell
   New-Item -ItemType Directory -Force C:\ProgramData\NetSentry | Out-Null
   Copy-Item .\pc-agent.ps1 C:\ProgramData\NetSentry\
   icacls C:\ProgramData\NetSentry /inheritance:r /grant:r "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F"
   ```

   (`S-1-5-32-544` = Administrators, `S-1-5-18` = SYSTEM — by SID so it works
   in any Windows language.)

2. **Edit the settings block** at the top of the copy: `$Core` (your launcher
   module, or leave it pointing nowhere), `$Services` and `$NeedsLogin`. The
   service ids must match `services` in NetSentry's workstation config.

3. **Make a key on the NetSentry host** (no passphrase — it is restricted
   instead):

   ```sh
   ssh-keygen -t ed25519 -N "" -C netsentry-pc-restricted -f ~/.ssh/netsentry_pc_ed25519
   ```

4. **Authorize it, pinned to the script.** For an account in the
   Administrators group the file is `C:\ProgramData\ssh\administrators_authorized_keys`
   (it must stay readable only by Administrators and SYSTEM); for a standard
   account it is `C:\Users\<user>\.ssh\authorized_keys`. One line:

   ```
   restrict,port-forwarding,permitopen="127.0.0.1:1234",from="<netsentry host>",command="powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\ProgramData\NetSentry\pc-agent.ps1" ssh-ed25519 AAAA...your-public-key... netsentry-pc-restricted
   ```

   - `restrict` turns off everything (shell, PTY, agent/X11 forwarding, all
     port forwards); `port-forwarding` + `permitopen` turn back on exactly the
     one forward to LM Studio. Leave both out if you don't want the AI part.
   - `from="…"` is the NetSentry host's address as the PC sees it (its LAN or
     Tailscale address, e.g. `192.0.2.10`). The key is useless from anywhere else.
   - `command="…"` runs the script whatever the caller asks for; the request
     only reaches it as `SSH_ORIGINAL_COMMAND`.

5. **Test from the NetSentry host:**

   ```sh
   ssh -i ~/.ssh/netsentry_pc_ed25519 -o BatchMode=yes user@pc.example status
   ssh -i ~/.ssh/netsentry_pc_ed25519 -o BatchMode=yes user@pc.example whoami   # must be refused
   ```

The script logs every action (never the text of a refused request) to
`C:\ProgramData\NetSentry\agent.log`.

### Update

Copy the new `pc-agent.ps1` over the installed one, but keep your own settings block (from
`$Core =` to the `# ====` line). Then test `status` as in step 5.

## Remove access

Delete the key's line from the `authorized_keys` file. Nothing else is needed;
the folder can be deleted too, and the task `NetSentry AnyDesk on` if there is one.

## Wake-on-LAN checklist

Waking the PC from Telegram needs all of these:

- **BIOS/UEFI:** "Wake on LAN", "Power On By PCI-E" or similar enabled; "ErP"/
  deep-sleep power saving disabled (it cuts power to the network card).
- **Network card** (Device Manager → the adapter → Advanced / Power Management):
  "Wake on Magic Packet" on, "Allow this device to wake the computer" on, and
  "Only allow a magic packet to wake the computer" on — otherwise ordinary
  network traffic can wake it at night. "Wake on pattern match" off.
- **Fast Startup off** (Control Panel → Power Options → "Choose what the power
  buttons do"). With it on, "shut down" is a half-hibernation in which many
  cards ignore the magic packet.
- **A fixed address:** a static DHCP lease for the PC's MAC, and on a router
  that relays the packet, a static ARP entry — a sleeping PC does not answer
  ARP, so the router would not know where to send it.
- **Another subnet?** A broadcast from NetSentry does not cross the router. Set
  `wake_to` to the router and forward UDP port 9 on it to the PC's address (on
  RouterOS: a `dst-nat` rule for UDP 9 to the PC, plus the static ARP entry).
  On a flat network, `wake_to` can simply be the broadcast address.
- Test: put the PC to sleep, then tap ⚡ Wake in `/pc`.
