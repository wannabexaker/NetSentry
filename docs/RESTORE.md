# The Pi is gone: from the copy to a running NetSentry

For a dead, lost or stolen machine, using the encrypted copy on the PC
([`self_backup`, `away`](PLUGINS.md#self_backup)). If the old machine still runs and only
a file is broken, use an archive in `~/backups/netsentry` and start at step 4.

Print this page, or keep it where you keep KeePassXC: it is of no use on the dead machine.

## You need

- The newest `netsentry-<date>.age`. It is on the PC in `C:\ProgramData\NetSentry\backups`.
- The entry **NetSentry backup key** in KeePassXC. Without it nobody can open the copy.
- A new Raspberry Pi or Debian machine, and this repository.

**The copy has:** settings, the vault with its key, everything NetSentry remembers, and the
other programs' backups it carries along (Home Assistant).

**The copy does not have:** SSH keys, Pi-hole, Tailscale, systemd units, and those other
programs themselves. Steps 5 and 7 cover them.

## 1. Was it stolen, or could someone have been in it?

Then treat every secret on it as known, before anything else: make a new bot token with
BotFather (`/revoke`), remove the old SSH keys from the router and from the PC's
`administrators_authorized_keys`, remove the machine in Tailscale. The backup key is not
affected: it was never on that machine.

Otherwise make sure that the old machine stays off. Two NetSentrys with one bot token
disturb each other.

## 2. Get the copy and check it

**On a Windows PC:** right-click `tools/backup-key/open-backup.ps1` → **Run with
PowerShell**. On the PC that keeps the copies, click **Get the newest copy from this PC**
and allow it; elsewhere choose the file. Paste the key, click **Check it**. It says when the
backup was made and what is in it.

Then **Unpack it into a folder**. You need one file from there: `netsentry-backup.tar.gz`.

To copy the file by hand instead, in a PowerShell that runs as administrator:

```powershell
Copy-Item C:\ProgramData\NetSentry\backups\netsentry-*.age $env:USERPROFILE\Downloads
```

Do not click "Continue" in Explorer to get into that folder: it would give your account
permanent rights there.

**On Linux, or without these scripts:** only the `age` program is needed. It asks for
nothing on the command line, and the key is not shown or saved:

```bash
sudo apt install age
umask 077
read -rsp 'Key from KeePassXC: ' KEY; echo
printf '%s\n' "$KEY" | age -d -i - -o netsentry-backup.tar.gz netsentry-*.age; unset KEY
tar -tzf netsentry-backup.tar.gz
```

(Use `bash`. Only one `.age` file may match; else write its whole name.) An error means that
the key is another one or the file is damaged: take the next older copy.

## 3. Prepare the new machine

Follow [INSTALL.md](INSTALL.md), steps 2 and 4: system packages and NetSentry itself, at
least the version you had. **Skip `netsentry init`** and the secrets: they come from the
copy. Install `age` too, for the next copies:

```bash
sudo apt install age
```

Use the same user name as before if you can. If not, correct the paths in `config.yaml`
in step 4.

## 4. Put the files back

Bring `netsentry-backup.tar.gz` to the new machine (`scp`), then, as the user NetSentry
runs as and with the service stopped:

```bash
umask 077
mkdir ~/restore && tar -xzf netsentry-backup.tar.gz -C ~/restore
mkdir -p ~/.config/netsentry ~/.local/share/netsentry ~/backups
cp -a ~/restore/config/. ~/.config/netsentry/
cp -a ~/restore/state/. ~/.local/share/netsentry/
chmod 600 ~/.config/netsentry/secrets.enc && chmod 400 ~/.config/netsentry/secrets.key
netsentry secret list
```

The last command must list the names of your secrets. Then the vault and its key fit.

If NetSentry ran as its own user (home `/var/lib/netsentry`), run these as that user:
`sudo -u netsentry -H bash`.

## 5. New SSH keys

They are not in the copy. Make each one at the path the settings already name:

| Key | Path | Where the public half goes |
|---|---|---|
| Router | `netsentry secret get SSH_KEY` shows it | The router's NetSentry user, in place of the old one ([INSTALL.md](INSTALL.md#3-verify-router-ssh)) |
| PC | `ssh_key` of `workstation` in `config.yaml` | The PC, in place of the old line; keep everything before `ssh-ed25519` ([pc-agent](../tools/pc-agent/README.md#install)) |

If the new machine has another address, also change `from="..."` on the PC, the address the
router's user is limited to, and `config.yaml`.

Connect once by hand with each key: the router must answer `TEST_OK`, the PC one line of
JSON to `status`.

## 6. Start it

```bash
netsentry start          # look at the messages, then Ctrl-C
```

Install the service ([INSTALL.md](INSTALL.md#7-install-systemd-service)) and start it.
In Telegram:

1. `/health`: everything green, or it says what is missing.
2. `/integrations`: NetSentry noticed that it was restored and paused the connected apps.
   Look at the list, then confirm it.
3. `/snapshot`: make a backup, then **Send a copy now**. The copy goes to the PC with the
   same public key; you need no new one.

## 7. The other programs

Pi-hole, Tailscale, the [read service](CONNECTED_APPS.md#set-up-once) and the root helper
are installed again from their own guides. Home Assistant: install it, stop it, then use
`~/restore/also/homeassistant.tar.gz` as in
[app-backup](../tools/app-backup/README.md#restore).

## 8. Clean up

The unpacked files hold your passwords in readable form. Delete them on both machines:

```bash
rm -rf ~/restore netsentry-backup.tar.gz
```

and on Windows the folder `NetSentry backup <date>`, then empty the Recycle Bin.

## Try it before you need it

Twice a year, run `open-backup.ps1`, check the newest copy, and stop there. It takes a
minute, leaves nothing behind, and proves that the key in KeePassXC and the copy fit.
