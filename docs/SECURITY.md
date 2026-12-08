# Operator security model

NetSentry can read network inventory and change router configuration. Treat the
Pi service account, Telegram bot, vault, and RouterOS SSH identity as privileged
components.

## Trust boundaries

- Telegram is the remote control plane. Only configured `allowed_chats` may
  dispatch commands or callbacks.
- The Pi service account can read local state and use the RouterOS SSH key.
- The RouterOS user defines the maximum router impact of a compromised service.
- The LAN dashboard exposes device metadata to anyone holding a valid session
  cookie and able to reach the bound socket.
- Connected apps reach only the read service, a separate process and user that
  can read the exported cards and nothing else of NetSentry. Apps can only look.
  AnyDesk reporters can only leave a report there, which NetSentry reads as untrusted.
- External tools (`git`, `yt-dlp`, `ping`, `vnstat`) are separate processes.

## Required controls

### Telegram

- Keep the bot token only in the encrypted vault.
- Configure an explicit chat-ID whitelist. Authorization is **fail-closed**: an
  empty/absent `allowed_chats` denies every command and the service refuses to
  start. Callbacks additionally verify the button presser, not just the chat.
- Destructive commands (`confirm_commands`, default `/rotate`, `/reboot`) require
  an explicit inline confirmation before running.
- A per-chat rate limit (token bucket) throttles command floods.
- Revoke and replace the bot token after suspected disclosure.
- Review unexpected commands in journald.

The whitelist reduces exposure but does not replace input validation.

### Vault

`secrets.enc` is Fernet-encrypted. `secrets.key` is the decryption authority.
Expected modes are `0600` and `0400` respectively. Back them up separately and
never commit either file. Never store both together off-box, except inside the
encrypted copy below.

### Encrypted backup copy

Off until `self_backup` has `away` ([PLUGINS.md](PLUGINS.md#the-encrypted-copy-on-the-pc)).
The copy on the PC holds everything, the vault key too. What protects it is the private key:

- Make it with `tools/backup-key/new-key.ps1` and keep it only in your password manager.
  Never put it on NetSentry's host, on the PC as a file, or in `config.yaml`.
- Keep a second copy of the password manager's file on another device. Without the key the
  copies cannot be opened by anyone.
- Leave `C:\ProgramData\NetSentry` to administrators. Do not click "Continue" in Explorer
  to get in; `open-backup.ps1` fetches a copy for you.
- Check the newest copy with `open-backup.ps1` twice a year.
- If the private key may be known to someone, make a new one, delete the old copies on the
  PC, and change the secrets in the vault.

### Router SSH

- Use a dedicated least-privilege RouterOS v7 user.
- Restrict its source address to the Pi.
- Use a dedicated SSH key with no shared administrative purpose.
- Grant only permissions required by enabled plugins.
- Review router logs and disable unused mutating plugins.

Guest rotation needs read/write access to `/interface wifi security` and
`/interface wifi`. Router writes are serialized inside the process, but the
lock does not coordinate with other external administrators.

### systemd sandbox

The supplied unit enables `NoNewPrivileges`, `PrivateTmp`, strict system
protection, read-only home access, and explicit `ReadWritePaths`. Keep plugin
state, logs, and GitHub clones under `~/.local/share/netsentry`; keep config and
vault under `~/.config/netsentry`.

Any custom writable directory is an explicit sandbox expansion and should be
limited to the exact required path.

### LAN dashboard

The dashboard token is random per process and compared in constant time. It
travels only in a one-time `/auth?token=` link; the server exchanges it for an
**HttpOnly, Secure, SameSite=Strict** session cookie and redirects to a
token-less URL, so it never persists in page URLs, browser history, referrers,
or API request lines. Restart NetSentry to rotate the token.

Bind to loopback (`127.0.0.1`) and terminate TLS with Tailscale Serve:

```
tailscale serve --bg --https 443 http://127.0.0.1:8088
```

Then set `public_base_url: https://<host>.<tailnet>.ts.net`. Restrict network
access with UFW/Tailscale and avoid public or broad LAN exposure. Use `0.0.0.0`
only after reviewing the firewall.

### Connected apps

Off until the read service is installed ([CONNECTED_APPS.md](CONNECTED_APPS.md)).

- It listens on the host's Tailscale address only. Do not put `tailscale serve`
  or another proxy in front of it, and open its port on the Tailscale interface
  only.
- An app proves its machine, not itself: tick only the cards that every program
  of yours on that machine may see.
- Allow a connection only when you started it and both numbers are the same.
- An AnyDesk reporter is no proof that nobody is connected: the account it runs in can
  stop it or make it lie. Set AnyDesk's allow-list on that PC as well.
- Review the apps in `/integrations` now and then, and always after restoring a
  whole disk image: an app removed since would be back, and only a restore of NetSentry's own
  backup is noticed.
- Keep `/var/lib/netsentry-read` and its two folders as the installer made them;
  run it again if in doubt.

### Subprocess inputs

YouTube accepts only full HTTP(S) URLs for `youtube.com` or `youtu.be`. GitHub
accepts only GitHub HTTP(S) URLs or `owner/repo`, then constructs the canonical
clone URL. Both pass user values after `--` to stop option parsing. Keep the
chat whitelist even with these controls.

## Data handling

Plugin state may contain MAC addresses, hostnames, URLs, repository metadata,
router log samples, and security alerts. Router backups may include the full
network configuration. Restrict state and backup permissions, encrypt off-box
copies, define retention, and do not attach raw files to public issues.

## Incident actions

1. Stop the service if router control may be compromised.
2. Revoke the Telegram token and RouterOS SSH key. Stop `netsentry-read` and
   remove the connected apps and AnyDesk reporters.
3. Rotate vault secrets and the vault master key.
4. Review journald, `alerts.jsonl`, RouterOS logs, and recent configuration.
5. Restore from a known-good router backup if required.
6. Restart only after credentials and access boundaries are verified.

For vulnerability reporting policy, see the repository-root `SECURITY.md`.
