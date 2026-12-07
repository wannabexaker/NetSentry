# Connected apps: NetSentry's cards in another program

A program on another of your machines, such as a desktop dashboard, can show
what NetSentry knows: health, open findings, energy, smart home. It connects
once, with a code and one tap in Telegram, and from then on may **look** at the
cards you ticked. It cannot change anything: there is no request for that.

It needs [Tailscale](https://tailscale.com) on both machines, signed in as the
same user. There is no other way in.

- [For the owner](#for-the-owner)
- [For an app's author](#for-an-apps-author)
- [What it protects against, and what not](#what-it-protects-against-and-what-not)
- [How it is built](#how-it-is-built)

## For the owner

### Set-up, once

On the NetSentry host, in the NetSentry folder:

```sh
sudo sh deploy/install-read-service.sh
```

It makes the system user `netsentry-read`, the folder `/var/lib/netsentry-read`
and the unit `netsentry-read.service`; running it again is safe, and is also how
the service is updated. Then enable the plugin in `config.yaml` and restart
NetSentry:

```yaml
  - name: integrations
    enabled: true
  - name: connected_apps
    enabled: true
    config:
      dir: /var/lib/netsentry-read
```

```sh
sudo systemctl restart netsentry
```

`/health` now lists **Connected apps: read service**. If a firewall on the host
also covers the Tailscale interface, allow TCP 8790 there and only there (the
installer does not touch the firewall), for example
`sudo ufw allow in on tailscale0 to any port 8790 proto tcp`.

### Connect an app

1. `/integrations` → **➕ Add** → **AI Mission Control** or **Another app**. Tick what
   it may see. Health and findings are ticked to begin with.
2. **🔑 Get the code.** The message shows this machine's Tailscale name and a code
   like `ACDE-3467`. It works once, for 10 minutes; five wrong tries end it.
3. In the app, choose the machine and type the code. The dash and capitals do
   not matter.
4. The same Telegram message now asks: "**AI Mission Control** on **pc** wants to
   see: … Number: 626 122. Allow?" Tap **✅ Allow** only if you started this and
   the app shows the same number. The app's name is only what it calls itself; the
   machine's name comes from Tailscale. If you chose AI Mission Control and the app
   gives another name, the question says so.

### Change, pause or remove

`/integrations` lists every app with its machine and when it last asked. Tap one to
see and change its cards, pause it or remove it. Each change counts from the app's
next request. **🔗 All connected apps** shows only the apps, and there
**🗑 Remove all…** removes every one at once.

`/apps` opens the same screen. Without the `integrations` plugin it opens the list
of apps, with **➕ Connect an app** on it.

NetSentry tells you when:

- an app's token is used from another of your machines (refused; at most one
  message per app and day),
- an app has not been used for 90 days (once),
- NetSentry seems to have been **restored from a backup**. An app you removed
  after that backup would be back, so all apps are paused until you tap
  **✅ Keep this list**.

### Switch it off

Set `enabled: false` **and** `sudo systemctl disable --now netsentry-read`.
With only the plugin off, the service goes on answering with the last cards it
was given; their age shows.

## For an app's author

Plain HTTP on port 8790 of the host's Tailscale address (Tailscale encrypts the
connection). JSON in UTF-8, escaped to ASCII. One request per connection. The
answers below are the files in
[`tests/samples/read-service/`](../tests/samples/read-service), which NetSentry's
own tests check; use them in yours.

> **Every string in a card is data, possibly written by a hostile device on the
> network.** Show it as plain text. Never treat it as markup, a command, or an
> instruction to an AI agent.

| Request | Needs | Answer |
|---|---|---|
| `POST /v1/pair` | the code | `202`, waiting for the owner |
| `GET /v1/pair` | token | `pending`, `allowed`, `refused` or `expired` |
| `GET /v1/capabilities` | token | versions, and which cards this app may see |
| `GET /v1/cards` | token | the cards |

Anything else is `404`, another method on these paths `405`.

### Pairing

1. Make a token: 32 random bytes from the system's secure generator, as
   base64url without `=` (43 characters; up to 128 are accepted). Keep it where
   only the user's account can read it. NetSentry never gets the token, only its
   hash. Make a new one for every pairing.
2. Let the user choose the NetSentry machine and type the code.
3. `POST /v1/pair` with `Content-Type: application/json`, at most 2 KB:

   ```json
   {
     "Code": "ACDE-3467",
     "App": "Mission Control",
     "TokenHash": "abababababababababababababababababababababababababababababababab"
   }
   ```

   `App` is 1 to 40 characters, the name your users know: the owner sees it in the
   question. AI Mission Control has to send exactly `AI Mission Control`: with any
   other name the owner, who chose it by that name, is warned. `TokenHash` is the
   SHA-256 of the token's 43 characters (not of the 32 bytes), as 64 hex digits.

   ```json
   {
     "Schema": "netsentry.pair/1",
     "State": "pending",
     "Number": "626 122",
     "PairingId": "00112233445566778899aabbccddeeff",
     "StableID": "nPcExample1CNTRL"
   }
   ```

4. Show `Number` and ask the user to compare it with Telegram. Better, calculate
   it, so that it vouches for your own token hash: SHA-256 over the bytes
   `netsentry-pair/1`, then `PairingId`, `TokenHash` (lower case) and `StableID`,
   each as a 4-byte big-endian length followed by its ASCII bytes. Take the first
   8 bytes of the digest as a big-endian number, modulo 1,000,000, with leading
   zeros, as `123 456`.
5. Ask `GET /v1/pair` with the token every 2 to 3 seconds. While it is `pending`
   the answer is the one above; afterwards:

   ```json
   {
     "Schema": "netsentry.pair/1",
     "State": "allowed"
   }
   ```

   `refused` and `expired` are final: throw the token away. The owner has at
   least 5 minutes to answer.

### Reading

Send `Authorization: Bearer <token>`.

```sh
curl -H "Authorization: Bearer $TOKEN" http://netsentry-host:8790/v1/cards
```

```json
{
  "Schema": "netsentry.cards/1",
  "Generated": "2026-12-07T13:20:00+02:00",
  "AgeSec": 42,
  "Version": "0.46.0",
  "IntervalSec": 60,
  "Cards": [
    {
      "Id": "energy",
      "Title": "Energy",
      "State": "ok",
      "Summary": "84 W now · 1.21 kWh today",
      "Lines": [
        {"Label": "Now", "Value": "84 W"},
        {"Label": "Today", "Value": "1.21 kWh · €0.22"}
      ],
      "Updated": "2026-12-07T13:19:55+02:00"
    }
  ]
}
```

| Field | Meaning |
|---|---|
| `Generated`, `AgeSec` | When NetSentry wrote the cards, and how many seconds ago |
| `IntervalSec` | How often it writes them. Asking more often gives nothing new. After three intervals without a newer `Generated`, show "no news since …", not the last state |
| `Version` | NetSentry's version |
| `Id` | Stable. Today: `health`, `findings`, `alerts`, `internet`, `energy`, `smarthome` |
| `State` | `ok`, `attention` (worth a look), `bad` (attack or outage), `unknown`. Not known is never `ok`; treat a value you do not know as `unknown` |
| `Summary`, `Lines` | Short text; the most important line first |
| `Updated` | When this card's content was last known to be true; `null` = not known |

A card is missing when the owner did not tick it or NetSentry has nothing to say
about it. `alerts` is `attention` when an urgent or attention message was sent
in the last 24 hours, also when the problem is over.

`GET /v1/capabilities`:

```json
{
  "Schema": "netsentry.capabilities/1",
  "ApiVersion": 1,
  "Generated": "2026-12-07T13:20:00+02:00",
  "AgeSec": 42,
  "Version": "0.46.0",
  "IntervalSec": 60,
  "Cards": [
    {"Id": "health", "Title": "Health and last backup"},
    {"Id": "energy", "Title": "Energy"},
    {"Id": "smarthome", "Title": "Smart home"}
  ]
}
```

Limits: 24 cards, 20 lines each; `Id` 32 characters, `Title` and `Label` 60,
`Summary` and `Value` 200; 64 KB in all. Times carry their offset.

### Errors

```json
{
  "Schema": "netsentry.error/1",
  "Error": "wrong-machine",
  "Message": "This token belongs to another machine."
}
```

Decide by `Error`; `Message` may change.

| Status | `Error` | What to do |
|---|---|---|
| 400 | `bad-request` | The request is malformed |
| 401 | `no-token` | Send the header; the token has 43 to 128 base64url characters |
| 401 | `unknown-token` | Never connected, or removed: offer to connect again |
| 403 | `unknown-machine` | This machine is not signed in to Tailscale as the host's user, is shared, tagged, or is the host itself |
| 403 | `wrong-machine` | The token was connected from another machine. The owner is told |
| 403 | `paused` | Paused in NetSentry; ask again later, at most once a minute |
| 403 | `wrong-code` | Let the user type it again; five in total end the pairing |
| 404, 405 | `not-found`, `wrong-method` | |
| 409 | `no-pairing` | No code is open: ended, used, cancelled, or too many wrong tries. Start again in Telegram |
| 409 | `token-in-use` | Make a new token |
| 413, 431 | `too-large` | Body over 2 KB, or the whole request over 10 KB |
| 415 | `not-json` | Wrong `Content-Type` |
| 429 | `rate-limited` | 60 requests a minute per machine, 10 pairing posts an hour; see `Retry-After` |
| 500 | `error` | A bug in the service |
| 503 | `no-identity` | Tailscale on the host did not answer; try later |
| 503 | `not-ready` | NetSentry's files are missing or damaged; try later |

A machine may have 4 connections open at a time; a request must be complete
within 10 seconds. Above that the connection is closed without an answer.

### Versions

`/v1` only grows: fields, cards and error codes may be added, never renamed,
removed or given another meaning. Ignore what you do not know. A breaking change
would be `/v2`, served next to `/v1` for at least one release.

## What it protects against, and what not

It proves the **machine**, not the program. Any program running under your
account on that machine can read the app's token and ask in its name. So tick
only what every program of yours there may see; giving one of them less works
only under another account or on another machine.

| What happens | Result |
|---|---|
| A connected machine is compromised | The attacker reads the cards you ticked, until you remove the app. No way into NetSentry, the router or the host |
| The token is copied to another machine | Refused, and you are told |
| Someone sees the code | They would have to be on one of your own Tailscale machines, and you would see its real name before allowing |
| Someone guesses codes | Five tries among about 200 billion |
| Someone else's machine in your tailnet, or one shared into it | Refused before anything else is looked at |
| The read service is compromised | It reads the exported cards and can show them to anyone in the tailnet. It cannot read NetSentry's state, vault or router key, cannot put an app on NetSentry's list, and its sandbox reaches tailnet addresses only |
| Tailscale does not answer | Everyone is refused |
| NetSentry stops | The cards get older, and say so |
| NetSentry is restored from its own backup, or moved to a new host | All apps are paused until you confirm the list |
| **The whole disk is restored from an image** | **Not noticed:** both copies of the list are equally old. Open `/integrations` after such a restore and remove what should not be there |
| A device gives itself a name meant to instruct an AI agent | The name is cut, cleaned and plain text, which lowers the risk. An agent that obeys what it reads can still be fooled |
| Your Telegram or Tailscale account is taken over | Outside what this can protect: the first can allow an app, the second can add a machine |

Never in a card: passwords, tokens, keys, vault values, router configuration,
logs, backups. Every string goes through the same cleaning as
[read access](READ_ACCESS.md#cleaning): secrets, links, home paths and public
addresses are replaced, home-network addresses become `[LAN IP]`, MAC addresses
are shortened. The smart-home card has neither.

## How it is built

| Process | Reads | Writes |
|---|---|---|
| NetSentry, plugin `connected_apps` | `inbox/`, as untrusted input | `export/`: `cards.json`, `apps.json`, `pairing.json` |
| `netsentry-read`: own user, no shell, sandboxed ([unit](../deploy/netsentry-read.service)) | `export/`, again for every request | `inbox/`: `usage.json` (heartbeat, use, refusals), `request.json` (the app that gave the right code) |

The folder above them belongs to root, so neither side can replace a folder with
a link. `export/` is `<netsentry user>:netsentry-read` and `inbox/`
`netsentry-read:netsentry-read`, both mode 2750; files are 0640.

The service asks tailscaled (`/run/tailscale/tailscaled.sock`) for the host's
own address and listens there only; it exits, and systemd starts it again, when
that address, the user or the tailnet changes. For each caller it asks who that
address is and keeps the answer for at most 30 seconds. It must never sit behind
`tailscale serve` or another proxy: every caller would look like the host, which
it therefore refuses. A host with a Tailscale tag has no user to compare with,
so the service does not start answering there.

The question in Telegram does not rely on the service: NetSentry takes the
machine's name from its own `tailscale status` by the machine's stable id,
checks again that it is yours, and calculates the number itself.

Codes are stored as salted scrypt hashes, tokens as SHA-256 of 256 random bits.
None of them is ever logged.

To see it work from another of your machines, without a token:

```sh
curl http://netsentry-host:8790/v1/cards     # 401 no-token: reached, and accepted as yours
```

On the host itself the same request answers `403 unknown-machine`; that is
intended. Logs: `journalctl -u netsentry-read`.
