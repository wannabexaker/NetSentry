# NetSentry threat model

Scope: NetSentry running as a systemd service on a Raspberry Pi, controlling a
MikroTik router over SSH and reading Pi-hole data, operated over Telegram and a
LAN dashboard. This complements [`SECURITY.md`](SECURITY.md) (operator controls)
with the adversarial view.

## Assets

| Asset | Why it matters |
|---|---|
| RouterOS SSH key + least-priv user | Full effect an attacker can have on the network |
| Telegram bot token | The remote control plane; token = command authority |
| Vault master key (`secrets.key`) | Decrypts every stored secret |
| Pi-hole FTL DB | DNS history of the whole household |
| Dashboard session token | Read access to live device inventory/traffic |
| Router config backups | The entire network configuration |
| Encrypted backup copies on the PC, and their private key | Together: every secret NetSentry has. The key is only in the owner's password manager |
| AnyDesk on the gaming PC | Full control of that PC for whoever is let in |
| Connected apps' tokens | Read access to the cards the owner ticked, from one machine |
| AnyDesk reporters' tokens | Reports about AnyDesk on one PC, from that PC; they read nothing |
| VirusTotal API key | The owner's VirusTotal account: its quota, and lookups in his name |

## Trust boundaries

1. **Telegram → bot.** Untrusted senders reach the bot; only `allowed_chats`
   are trusted. Fail-closed.
2. **Browser → dashboard.** Untrusted until it presents a valid session cookie.
3. **Bot process → router.** The SSH user bounds the blast radius.
4. **Plugins → external tools** (`git`, `yt-dlp`): user-supplied arguments cross
   into subprocesses.
5. **Connected app → read service.** Untrusted until Tailscale names the machine
   as the owner's and the token belongs to that machine.
6. **Read service → NetSentry.** The service is exposed to the tailnet, so
   NetSentry reads its files as untrusted input; it cannot give anyone access.
7. **AnyDesk's files → PC agent.** Ordinary users of the PC can write some of them,
   and a visitor chooses its own name. Read with limits, parsed strictly, never
   passed on as they are.
8. **AnyDesk reporter → read service → NetSentry.** The only thing another machine can
   write. Checked strictly on both sides, one small file per reporter, its times and
   names not believed; no report starts an action.
9. **NetSentry → the PC's backup folder.** The PC takes one encrypted file a day and trusts
   only its own clock and names; it gives none back. The file can be made by anyone who has
   the public key, so `open-backup.ps1` treats its content as untrusted.
10. **VirusTotal → NetSentry.** An outside answer: read with a size limit, parsed
    strictly, cleaned and escaped, never acted on by itself. The link shown is built
    by NetSentry, not taken from the answer.
11. **Tailscale status → NetSentry.** Device names come from the tailnet's members;
    they are cleaned and only shown.

## Adversaries

- **Remote, no credentials** — finds the bot / dashboard, tries to command it.
- **On-path LAN attacker** — ARP/DHCP spoofing, rogue AP, DNS tunnelling.
- **Compromised client** — malware beaconing / exfil over DNS.
- **Local unprivileged user on the Pi** — tries to read secrets or the SSH key.

## Threats → mitigations (STRIDE-flavoured)

| Threat | Mitigation | Status |
|---|---|---|
| **Spoofing** the operator (unauthorized commands) | Fail-closed `allowed_chats`; callback sender (`from.id`) verified; refuse to start without a whitelist | ✅ |
| **Tampering** via command injection into RouterOS | MAC validation + `_routeros_quote` on every mutating sink | ✅ |
| **Repudiation** / no trail | Append-only `alerts.jsonl`; commands logged to journald | ✅ |
| **Information disclosure** — dashboard token in URL | One-time `/auth` → HttpOnly/Secure/SameSite cookie; token never in URL/logs | ✅ |
| **Information disclosure** — secrets at rest | Fernet vault, key `0400`, ciphertext `0600`, systemd `ProtectHome` | ✅ |
| **Denial of service** — command flooding | Per-chat token-bucket rate limit; bounded worker pool | ✅ |
| **Elevation** — bot process escaping its sandbox | `NoNewPrivileges`, `ProtectSystem=strict`, scoped `ReadWritePaths`, `PrivateTmp` | ✅ |
| **Spoofing** a connected app (copied token, other machine) | Token bound to Tailscale's stable machine id; other users', shared and tagged machines refused; no answer from tailscaled = refused; owner told | ✅ |
| **Spoofing** while connecting (seen or guessed code) | 8-character code, 10 min, one use, 5 tries; the owner's tap shows the machine's name from Tailscale and a number both sides calculate | ✅ |
| **Elevation** — read service compromised | Own user, sandbox, no access to NetSentry's files, tailnet addresses only; no actions exist; the lists of apps and reporters are NetSentry's | ✅ |
| **Tampering** — false AnyDesk reports (stolen token, hostile PC or read service) | Token bound to its machine and role; a report speaks for its own PC only, strict check, size and rate limits; worst case is a false or missing message | ◑ not for a compromised PC or read service |
| **Silenced reporter** | "No news" after 12 min, never "nobody"; message when the PC is online in Tailscale and silent for 15 min | ✅ detect |
| **Removed app returns** with a restored backup | Random revision in the list and its export; a mismatch pauses all apps until confirmed | ◑ not for a whole disk image |
| **Stranger on the PC** through AnyDesk | `anydesk`: urgent alert for an unknown device, changed protection settings, off in two taps; prevention (allow-list, two-factor) is set by hand in AnyDesk | ✅ detect |
| **Lock-out** by switching AnyDesk off | The PC sets up and checks the restart before it stops the service; the start type stays as it is | ✅ |
| **Disclosure** — the PC or a copied file falls into other hands | Encrypted with `age` for a key that is on neither machine | ✅ |
| **Tampering** — a taken-over NetSentry host wants the good copies gone | No word to delete, rename or overwrite; one file a day; the PC keeps the newest 8, everything younger than 30 days and the first of each of the last 13 months | ✅ |
| **Denial of service** — backups that fill the PC's disk | Size limit, one a day, none when less than 10 GB would stay free | ✅ |
| **Backups that silently stop** | Stored only after the PC read the hash from its disk; message after 14 days or two failed tries | ✅ |
| **Tampering** — a false backup file that writes outside its folder | Names checked, only plain files, a new folder for the owner's account alone | ✅ |
| **Destructive fat-finger / hijack** | Confirmation tier on destructive commands | ✅ |
| **Disclosure** — the VirusTotal key (logs, redirect, Telegram) | Vault only; sent only in the `x-apikey` header, no redirect followed, never logged, never shown or accepted in Telegram; hidden prompt on the CLI | ✅ |
| **Disclosure** — what the household looks up, to VirusTotal | Tap only; main domain by default; inside, Tailscale, local and own names refused; never uploads or submits | ◑ a checked name becomes VirusTotal data |
| **Denial of service** — VirusTotal quota burnt | Own daily cap, 4/min bucket, cache, no retries, one lookup at a time | ✅ |
| **Spoofing** — a remote way in that the owner forgot (Back to Home, a new tailnet device) | `remote_watch`: urgent alert for a new tailnet device and for Back to Home not off; both arm the alarm | ✅ detect |
| **Tampering** — router login by someone else | `alarm`: logins by accounts that are not NetSentry's arm it; lock / cut / close access after a confirm tap; Unlock restores the recorded state | ✅ detect + respond |
| **On-path LAN attack** (ARP spoof / MITM) | `threat_detector`: IP/MAC conflict + MAC-change detection | ✅ detect |
| **DNS exfil / DGA / malware C2** | `threat_detector`: tunnel aggregation + high-abuse TLDs + newly-seen domains | ✅ detect |
| **Supply-chain** — vulnerable/backdoored dependency | CI: `pip-audit`, `bandit`, `gitleaks`, Dependabot, SBOM | ✅ |
| **Transport interception** (dashboard) | Tailscale WireGuard tunnel (always) + optional `tailscale serve` TLS | ◑ TLS pending tailnet HTTPS toggle |

## Residual risks (accepted / roadmap)

- **Router transport is SSH + pretty-print parsing.** A firmware change can
  break parsing; the SSH user is broad. Roadmap: RouterOS REST API + scoped
  token (least privilege). *(Phase 3, not yet done.)*
- **Detection is heuristic.** Tunnel/DGA and ARP signals can miss slow or novel
  attacks and can false-positive; first run baselines silently to limit noise.
- **Rogue-DHCP / deauth / port-scan** detection needs router-side features not
  yet wired.
- **AnyDesk is watched through its own log**, which is not documented and can be
  changed by the PC's user or an administrator. A renamed copy is not seen. What
  cannot be read is "not known", never "nobody".
- **A compromised NetSentry host** could switch AnyDesk off and on and read the ids
  of its visitors. It gets no shell on the PC and no AnyDesk password.
- **A compromised NetSentry host** reads the live vault anyway, and can send a worthless file
  that only looks encrypted: the PC cannot look inside. Older copies stay. Only opening a
  copy proves it.
- **An administrator of the PC, or malware with those rights,** can delete the copies. They
  are a second place, not the only one.
- **`age` does not say who encrypted a file.** Unpack only copies you took from your own PC.
- **A connected app proves its machine, not the program.** Anything running as
  the owner there can read the same cards.
- **An AnyDesk reporter runs in the owner's account.** Whoever controls that account
  can stop it or send false reports with its token. A compromised read service can do
  the same for every PC that reports, and sees the ids in the last reports.
- **Text in cards can come from hostile devices** (names, domains). It is cleaned
  and limited, but an AI agent that obeys what it reads can still be fooled.
- **Telegram is a third party.** A Telegram-side compromise or a leaked token is
  outside NetSentry's control; mitigated by whitelist + confirmation + rotation.

## Reporting

Vulnerabilities: see the repository-root `SECURITY.md` reporting policy.
