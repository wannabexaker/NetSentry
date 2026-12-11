# Installation

This is the supported installation path for a Raspberry Pi or Debian host
running Python 3.11 or newer.

## 1. Prerequisites

- A RouterOS v7 router using `/interface wifi` (`wifi-qcom` on the live
  deployment).
- A dedicated, least-privilege RouterOS SSH user restricted to the Pi source
  address.
- SSH key authentication from the Pi to the router.
- A Telegram bot token and the operator chat ID.
- Tailscale when the LAN dashboard must be reachable remotely.

Do not place real addresses, tokens, usernames, or keys in the repository.

## 2. Install system packages

```bash
sudo apt update
sudo apt install -y \
  python3 python3-pip python3-venv \
  sqlite3 qrencode speedtest-cli vnstat yt-dlp git openssh-client
```

If Pi-hole runs on the same host:

```bash
sudo usermod -aG pihole "$(id -un)"
```

## 3. Verify router SSH

Generate a dedicated key if one does not already exist:

```bash
ssh-keygen -t ed25519 -f ~/.ssh/netsentry-router-key -N ""
```

Import its public key for the dedicated RouterOS user, then verify from the Pi:

```bash
ssh -i ~/.ssh/netsentry-router-key \
  <ROUTER_USER>@<ROUTER_IP> ':put TEST_OK'
```

The expected output is `TEST_OK`.

## 4. Install NetSentry

```bash
git clone <NETSENTRY_REPOSITORY_URL> ~/NetSentry
cd ~/NetSentry
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install .
netsentry --version
```

For an editable operator checkout, replace the last install command with
`python -m pip install -e .`.

## 5. Initialize config and vault

```bash
netsentry init
netsentry secret set TELEGRAM_TOKEN '<TELEGRAM_TOKEN>'
netsentry secret set TELEGRAM_CHAT_ID '<CHAT_ID>'
netsentry secret set ALLOWED_CHAT_ID '<CHAT_ID>'
netsentry secret set ROUTER_HOST '<ROUTER_IP>'
netsentry secret set ROUTER_USER '<ROUTER_USER>'
netsentry secret set SSH_KEY '<ABSOLUTE_SSH_KEY_PATH>'
netsentry secret list
```

AI is optional and no plugin needs it today. To connect one, set `ai:` in
`config.yaml`: `provider: ollama` with the `OLLAMA_HOST` secret, or
`provider: openai` with a `base_url` for any OpenAI-compatible server (LM
Studio, vLLM, llama.cpp). Both forms are in `config.example.yaml`.
The `secret list` command prints key names, not values.

Edit `~/.config/netsentry/config.yaml`. At minimum, verify:

- the enabled plugin list;
- `guest_wifi_rotator.ssid` and `security_profile`;
- backup and Pi-hole paths;
- dashboard `bind_host` and `public_host`;
- cron schedules.

`lan_dashboard.bind_host: auto` binds the Tailscale IPv4 address when present,
otherwise loopback. Set `0.0.0.0` only as an explicit exposure decision.

## 6. Foreground verification

```bash
netsentry start
```

Send `/help` and `/status`. If guest rotation is enabled, follow the manual
checks in [Guest WiFi rotation](GUEST_WIFI.md) before using `/rotate` in
production. Stop the foreground run with Ctrl-C.

Configuration now fails fast for missing router/notifier fields, unresolved
vault references, duplicate IDs/names, and missing required guest WiFi keys.

## 7. Install systemd service

The repository unit contains the `__USER__` placeholder:

```bash
cd ~/NetSentry
sudo sed "s/__USER__/$(id -un)/g" deploy/netsentry.service | \
  sudo tee /etc/systemd/system/netsentry.service >/dev/null
sudo systemctl daemon-reload
sudo systemctl enable --now netsentry
sudo systemctl status netsentry
```

Ensure `ExecStart` points to the installed `netsentry` executable. For the
venv layout above, use `/home/<USER>/NetSentry/.venv/bin/netsentry start`.

## systemd writable paths

`ProtectHome=read-only` is enabled. The template permits writes only to:

```text
/home/__USER__/.config/netsentry
/home/__USER__/.local/share/netsentry
/home/__USER__/backups
```

The GitHub plugin now defaults to
`~/.local/share/netsentry/repos`, so no sandbox widening is required. If
`github_explorer.base_dir`, the log file, or the backup directory is moved
outside these roots, add that exact path to `ReadWritePaths`, run
`systemctl daemon-reload`, and restart the service.

## Optional: run NetSentry as a dedicated user

The template runs NetSentry as your login user. On a machine that also hosts
other things, a separate system user is safer: a bug or a compromised plugin
then has no sudo, no Docker socket and no access to your home folder. Nothing
in NetSentry depends on which user runs it; only the paths move.

The steps below assume the code lives in `~/NetSentry` and is installed with
the venv layout above. Replace `<you>` with your login user.

1. Create the user: no password, no login shell, no `authorized_keys`, home in
   `/var/lib/netsentry`. Add the groups for the features you use: `pihole`
   (Pi-hole database and API password), and on a HIDway host `hidway-ops`
   (`/hidway`) and `hidway-inject` (`/keyboard`). Never add it to `sudo` or
   `docker`.

   ```bash
   sudo useradd --system --user-group --home-dir /var/lib/netsentry --create-home --shell /usr/sbin/nologin netsentry
   sudo usermod -aG pihole netsentry
   sudo chmod 0750 /var/lib/netsentry
   ```

2. Move the code where the new user can read it but not change it, and keep a
   symlink so your own update commands still work:

   ```bash
   sudo systemctl stop netsentry
   sudo mv ~/NetSentry /opt/netsentry && ln -s /opt/netsentry ~/NetSentry
   sudo chown -R <you>: /opt/netsentry && sudo chmod -R a+rX,go-w /opt/netsentry
   ```

   Then reinstall from the new path so nothing points into your home folder: a
   venv keeps absolute paths, so recreate it (`python3 -m venv --clear
   /opt/netsentry/.venv`, then `/opt/netsentry/.venv/bin/python -m pip install
   /opt/netsentry`); a system-wide editable install is redone with `sudo pip
   install -e /opt/netsentry`.

3. Copy the state, keys and backups to the new home, then hand them over.
   Copy rather than move: the originals are your way back.

   ```bash
   sudo mkdir -p /var/lib/netsentry/.config /var/lib/netsentry/.local/share /var/lib/netsentry/.ssh /var/lib/netsentry/backups
   sudo cp -a ~/.config/netsentry /var/lib/netsentry/.config/
   sudo cp -a ~/.local/share/netsentry /var/lib/netsentry/.local/share/
   sudo cp -a ~/.ssh/<router-key> ~/.ssh/known_hosts /var/lib/netsentry/.ssh/
   sudo cp -a ~/backups/netsentry ~/backups/router /var/lib/netsentry/backups/
   sudo chown -R netsentry: /var/lib/netsentry
   sudo chmod 700 /var/lib/netsentry/.ssh && sudo sh -c 'chmod 600 /var/lib/netsentry/.ssh/*'
   ```

   Copy every other outbound key a plugin uses as well (for example the
   workstation key). `~/…` paths in `config.yaml` resolve to the new home on
   their own. **Absolute paths do not:** check `config.yaml` *and the vault*
   for `/home/<you>/…` (a router `ssh_key: ${vault:SSH_KEY}` holding an
   absolute path is the usual one) and change them to `~/…` or
   `/var/lib/netsentry/…`. With `ProtectHome=yes` a forgotten home path makes
   the router unreachable.

4. Edit `/etc/systemd/system/netsentry.service`:

   ```ini
   User=netsentry
   Group=netsentry
   SupplementaryGroups=pihole
   WorkingDirectory=/opt/netsentry
   ProtectHome=yes
   ReadWritePaths=/var/lib/netsentry
   ```

   Keep the existing `ReadWritePaths=-/var/lib/hidway/inbox` line,
   `NoNewPrivileges` and the capabilities. Point `ExecStart` at the new venv if
   you use one.

5. If the root helper is installed, its two units name the request file by
   path. Point them at the new home:

   ```bash
   sudo sed -i 's#/home/<you>/\.local/share/netsentry#/var/lib/netsentry/.local/share/netsentry#' /etc/systemd/system/netsentry-power.path /etc/systemd/system/netsentry-power.service
   ```

6. Start and check:

   ```bash
   sudo systemctl daemon-reload && sudo systemctl restart netsentry-power.path && sudo systemctl start netsentry
   ps -o user= -p "$(systemctl show -p MainPID --value netsentry)"
   sudo journalctl -u netsentry -n 100 --no-pager
   ```

   The process should run as `netsentry`, the log should show no
   `ssh exit 255` from the router, and `/health` should be all green.

**Afterwards:** your own login still deploys (it owns `/opt/netsentry`), but
NetSentry's files are now read with `sudo`. To go back, restore the unit files
you edited, remove the symlink and move the code back. The copies in your home
folder were never changed.

## Dashboard firewall assumptions

The dashboard uses an ephemeral URL token, but the token is not a substitute
for a firewall. Permit TCP `8088` only on the intended Tailscale interface and
keep it blocked on untrusted LAN/WAN interfaces. The token rotates whenever
NetSentry restarts.

## Upgrade

```bash
cd ~/NetSentry
git pull --ff-only
. .venv/bin/activate
python -m pip install .
sudo systemctl restart netsentry
sudo journalctl -u netsentry -n 100 --no-pager
```

Existing `config.yaml` and state files remain compatible. Add
`telegram_bot.worker_threads`, `lan_dashboard.public_host`, or the new defaults
only when explicit control is needed. See [Operations](OPERATIONS.md) for
routine administration.

## Optional: let `/restart` and `/maintenance` act on the Raspberry Pi

NetSentry runs unprivileged and sandboxed, so it cannot reboot the machine,
run apt or clean Docker on its own. **Restart → Raspberry Pi** and
`/maintenance` need a small root helper: a script plus two systemd units
(replace `__USER__` with the service user). Run from the repository folder:

```bash
sudo install -D -o root -g root -m 0755 deploy/netsentry-maintenance-helper.sh /usr/local/lib/netsentry/maintenance-helper
```

```bash
sudo install -d -o root -g root -m 0755 /var/lib/netsentry-maintenance /var/log/netsentry-maintenance
```

```bash
sed "s/__USER__/$USER/g" deploy/netsentry-power.path | sudo tee /etc/systemd/system/netsentry-power.path
```

```bash
sed "s/__USER__/$USER/g" deploy/netsentry-power.service | sudo tee /etc/systemd/system/netsentry-power.service
```

```bash
sudo systemctl daemon-reload && sudo systemctl enable --now netsentry-power.path
```

When updating from a version before 0.37.0 the units already exist: copy the
script and create the folders as above, reinstall both units, then
`sudo systemctl daemon-reload && sudo systemctl restart netsentry-power.path`.

The path unit watches `~/.local/share/netsentry/power/request` (the service
user's home; see the dedicated-user section above if that is not `/home`); the service
runs the helper, which deletes the file first and acts only on one word from a
fixed list (`reboot`, `refresh`, `upgrade`, `prune`, `tidy`, `kernels-plan`,
`kernels`, `eeprom`, `status`, `health`, `dns-plain`, `dns-encrypted` — these
two switch Pi-hole's upstream, see [DNS privacy](DNS_PRIVACY.md) — and
`ts-shields-up`, `ts-shields-down` — Tailscale shields for the alarm's "close
access from outside", see [Alarm](ALARM.md)). Its answers go to `/var/lib/netsentry-maintenance`
(root-owned, readable by NetSentry, not writable), its logs to
`/var/log/netsentry-maintenance` (the newest 20). Without the helper, the
buttons report that it is not installed and nothing happens. To use
`/maintenance`, also enable the `maintenance` plugin in `config.yaml`.

## WiFi monitor adapter and rfkill

A USB WiFi adapter is usually rfkill soft-blocked after a reboot until a WiFi
country is set. The shipped unit clears it for `wlan1` with an
`ExecStartPre=+…` line; change the interface name there if yours differs. If
the monitor still cannot start, `/health` and a Telegram message say why.
