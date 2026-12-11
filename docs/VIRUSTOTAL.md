# VirusTotal checks

NetSentry can ask [VirusTotal](https://www.virustotal.com) what it knows about
an outside IP address or domain: how many security engines flag it, its
community reputation, who owns the network or registered the name, and when
it was last analysed. It is a lookup, nothing more, and it only happens when
you tap a button.

## What it does

- A `🧪 VirusTotal` button appears next to outside names and addresses that
  NetSentry already shows you:
  - flagged domains in `/threats` and the daily threat report,
  - the answer of `/who` for a domain,
  - a name in the privacy map (`/privacy`),
  - destinations in the "tried to reach … blocked" alerts of `/internet`,
  - public source addresses of failed router logins (the alert and `/security`).
- A tap sends **one** read-only request (`GET /api/v3/domains/<name>` or
  `GET /api/v3/ip_addresses/<ip>`) and answers in a new message:

  ```
  ⚠️ example.com — 7 of 93 engines flag it
  Flagged by: EngineA, EngineB, EngineC +4 more
  Detections: 7 malicious · 1 suspicious · 64 harmless · 21 undetected
  Community: reputation -12 · votes 0 good / 3 bad
  Registered: Mar 2024 · Example Registrar
  Categories: phishing
  Last analysed: 3 h ago
  [🌐 Open on VirusTotal] [🔍 Check full name]
  [⛔ Block example.com] [✅ Trust example.com]
  [🔎 Who asked?]
  ```

  Block, Trust and Who asked appear when the plugins behind them are loaded;
  they keep their own confirmation. VirusTotal's verdict never blocks or
  trusts anything by itself.
- By default the **main domain** is looked up (`cdn.a.example.com` →
  `example.com`). `🔍 Check full name` looks up the exact name, after a tap.
- `/vt` shows how many checks are left today, recently flagged names as
  buttons, and your recent answers (shown again from the cache, free).
  `/vt example.com` checks one name.

Nothing is ever uploaded, and there is no "submit for scanning".

## Privacy: what a lookup reveals

VirusTotal's API documentation says that an indicator queried through the API
is added to the VirusTotal dataset, which its community can access. So **a
name or address you check becomes part of VirusTotal's data**. VirusTotal (part
of Google) also sees your account and your home's public IP address with each
request.

To keep that small, NetSentry refuses — before a button is even drawn:

- private, loopback, link-local, multicast, reserved and documentation
  addresses, carrier-grade NAT `100.64.0.0/10` (Tailscale), Tailscale IPv6,
  `192.168.216.0/24` (MikroTik Back to Home);
- local and special names: `.local`, `.lan`, `.home`, `.internal`, `.corp`,
  `.localhost`, `.test`, `.example`, `.invalid`, `.arpa` (reverse lookups),
  `.onion`, `ts.net` and `tailscale.net`;
- the router's address, the hosts of your watched web sites and the
  dashboard's public address;
- anything in `never_check` (add your home's public IP and your own domains).

The main-domain default sends less than the full name; the full name goes only
after a second tap, with a warning.

## Setting the key

You need a free VirusTotal account and its API key (your profile → API key).
The key lives in NetSentry's encrypted vault and nowhere else: not in
`config.yaml`, never in Telegram.

On NetSentry's machine, as the account that runs NetSentry:

```sh
netsentry secret set VIRUSTOTAL_API_KEY
Value (hidden):
Again, to check:
```

The key is asked for without being shown and stays out of the shell history.
Then open `/vt` and tap `🔄 Refresh`: no restart is needed. To remove it:
`netsentry secret delete VIRUSTOTAL_API_KEY`.

Do not paste the key into Telegram: it would stay in the chat history. If the
key ever leaks, create a new one on virustotal.com and set it again.

Without a key every `🧪` button (and `/vt`) opens a "VirusTotal key not set"
screen with these steps.

## Limits

The free API allows 4 requests a minute and 500 a day, for personal,
non-commercial use. NetSentry keeps below that by itself:

| | |
|---|---|
| Per minute | at most `per_minute` (4); a fifth tap says when to try again |
| Per day | at most `daily_budget` (100) per UTC day; a 429 from VirusTotal wins |
| Cache | an answer is reused for `cache_hours` (24 h), "nothing known" for 6 h |
| Retries | none: one tap is at most one request |

If VirusTotal refuses the key (401/403), no more requests are sent until a
different key is set, and `/health` shows it.

## Config

```yaml
  - name: virustotal
    enabled: true
    config:
      daily_budget: 100        # 1-500
      per_minute: 4            # 1-4
      cache_hours: 24          # 1-168
      timeout_s: 10            # 3-20
      scope: registrable       # registrable | full
      never_check: []          # addresses, networks (CIDR) and names never sent
```

## Security notes

- The key is sent only in the `x-apikey` header of an HTTPS request to
  `www.virustotal.com` (TLS 1.2+, certificate checked). The client follows no
  redirect, so the key can't be forwarded to another host.
- The key is never logged; logs name the kind of lookup, not the target.
- Answers are read with limits: at most 1 MiB, typed fields only, control and
  direction characters removed, every value escaped before it is shown. The
  "Open on VirusTotal" link is built by NetSentry, never taken from the answer.
- The cache (`vt_cache.json`) and button references (`vt_refs.json`) are kept
  with mode 0600 and left out of NetSentry's own backups.
