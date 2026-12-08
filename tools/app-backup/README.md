# app-backup: another app's settings inside NetSentry's backup

`app_backup.py` packs the settings folder of an app that runs on the same host
(Home Assistant, for example) into one archive. NetSentry's `self_backup`
plugin then carries that archive inside its own weekly backup and warns when it
is missing or too old. NetSentry never gets access to the app's folder itself.

The app keeps running: SQLite databases are copied through SQLite, other files
are copied again if they change meanwhile. The finished archive is read back
before it replaces the previous one.

**The archive holds whatever the app stores, readable passwords and tokens
included.** It is written for its owner and one group only, and NetSentry
leaves it out of the copy it can send to Telegram. The
[encrypted copy](../../docs/PLUGINS.md#the-encrypted-copy-on-the-pc) on the PC has it.

## Install

As root, for an app whose settings are in `/opt/homeassistant/config`:

```bash
install -m 0755 app_backup.py /usr/local/sbin/app-backup
install -d -m 0750 -o root -g netsentry /var/backups/homeassistant
```

`/etc/systemd/system/homeassistant-backup.service`:

```ini
[Unit]
Description=Pack Home Assistant's settings for the NetSentry backup

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I /usr/local/sbin/app-backup /opt/homeassistant/config /var/backups/homeassistant/homeassistant.tar.gz --group netsentry
ProtectSystem=strict
ReadWritePaths=/var/backups/homeassistant /opt/homeassistant/config
PrivateNetwork=yes
NoNewPrivileges=yes
Nice=10
```

(The app's folder is writable only because SQLite needs its `-shm` file to read
a live database; the script changes nothing there.)

`/etc/systemd/system/homeassistant-backup.timer`:

```ini
[Unit]
Description=Daily, before NetSentry's own backup

[Timer]
OnCalendar=*-*-* 03:10
Persistent=true

[Install]
WantedBy=timers.target
```

Then `systemctl enable --now homeassistant-backup.timer`, and in NetSentry's
`config.yaml`:

```yaml
  - name: self_backup
    config:
      also:
        - name: Home Assistant
          file: /var/backups/homeassistant/homeassistant.tar.gz
```

## Restore

Stop the app, extract `also/homeassistant.tar.gz` from the NetSentry archive,
extract that as root with `tar -xpzf` over the app's parent folder, remove any
old `*.db-wal` and `*.db-shm` files there, and start the app.
