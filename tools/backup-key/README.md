# backup-key: the key of the encrypted backup copies

NetSentry can keep an encrypted copy of its backup on your PC
([`self_backup`, `away`](../../docs/PLUGINS.md#self_backup)). Two windows for your side of it:

| Script | What it does |
|---|---|
| `new-key.ps1` | Makes the key, once. The private key goes into KeePassXC, the public key into NetSentry |
| `open-backup.ps1` | Opens a copy with the private key: only checks it, or unpacks it |

For Windows 10 or 11. Right-click a script → **Run with PowerShell**, without administrator
rights. If Windows refuses to run scripts:

```powershell
powershell -ExecutionPolicy Bypass -File .\new-key.ps1
```

## Before you start

- The [age](https://github.com/FiloSottile/age) program: `winget install FiloSottile.age`, or
  put `age.exe` and `age-keygen.exe` next to these scripts. The scripts download nothing.
- The folders `tools/backup-key` and `tools/common` of this repository, next to each other.

## The key

1. **Copy the key** and save it in KeePassXC as the password of a new entry,
   **NetSentry backup key**. It leaves the clipboard after a minute.
2. **Paste it back** from KeePassXC. This proves that it is saved.
3. **Copy the public key** into NetSentry's `config.yaml`:

   ```yaml
   - name: self_backup
     config:
       away:
         recipient: age1...        # the public key
   ```

The key is the classic kind (`age1` and 58 more characters). Newer versions of `age` also
make post-quantum keys (`age1pq1...`), which the `age` of Debian cannot use.

**If the private key is lost, nobody can open the copies.** Keep a second copy of the
KeePassXC file on another device. To change the key, run `new-key.ps1` again and replace
`recipient`; keep the old key as long as you keep copies made for it.

## Opening a copy

Choose the file, paste the key, **Check it**. The copy is decrypted in memory and read to the
end; the window says when it was made and what is in it. Nothing is written.

**Unpack it into a folder** makes a new folder that only your account can open, with the
files and, for a new machine, the whole backup as `netsentry-backup.tar.gz`. Your passwords
are readable in there: delete it when you are done. Folders of OneDrive are refused.

From the copy to a running NetSentry: [RESTORE.md](../../docs/RESTORE.md).

## Where the private key is

In the memory of the window and of `age`, and for at most a minute in the clipboard, marked so
that Windows' clipboard history and cloud sync leave it out. Never in a file, on a command
line or in a log, and on the screen only if you click **Show the key**. A program that already
spies on your account can still read it.
