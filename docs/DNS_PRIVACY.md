# DNS privacy

How to stop the ISP from reading your DNS lookups, and how NetSentry's `/dns`
watches the result. Written for a Raspberry Pi running Pi-hole v6 behind a
MikroTik router; the idea carries over to other set-ups.

## Why

Pi-hole blocks ads, but it still has to ask somebody for every name it does not
block. By default that is the ISP's resolver, or a public one over plain UDP
port 53 — either way the ISP can read every name every device looks up, and
some ISPs log or rewrite them.

The fix: Pi-hole asks a small resolver on the same Pi, and that resolver sends
every question on over **DNS-over-TLS** (TCP port 853) to public resolvers. The
ISP then sees encrypted connections to Quad9 and Cloudflare, not the names.
The local resolver also validates **DNSSEC**, so a forged answer is refused.

```
devices ──► router ──► Pi-hole :53 ──► unbound 127.0.0.1:5335 ══TLS:853══► Quad9 / Cloudflare
```

What it does **not** hide: the IP addresses your devices connect to, and
usually the site name sent at the start of each encrypted connection (TLS SNI).
Encrypted DNS hides the lookups, not the visits.

The new risk: if the local resolver stops, Pi-hole answers SERVFAIL for
everything and the whole house loses DNS. That is what the `/dns` watchdog and
the escape hatch below are for.

## 1. unbound on 127.0.0.1:5335

```sh
sudo apt install unbound ca-certificates
```

`/etc/unbound/unbound.conf.d/dot-forward.conf`:

```
server:
    interface: 127.0.0.1
    port: 5335
    access-control: 127.0.0.0/8 allow
    do-ip4: yes
    do-ip6: no                 # only when the Pi has no IPv6 route upstream
    do-udp: yes
    do-tcp: yes
    tls-cert-bundle: /etc/ssl/certs/ca-certificates.crt
    hide-identity: yes
    hide-version: yes
    qname-minimisation: yes
    prefetch: yes
    edns-buffer-size: 1232

forward-zone:
    name: "."
    forward-tls-upstream: yes
    forward-addr: 9.9.9.9@853#dns.quad9.net
    forward-addr: 149.112.112.112@853#dns.quad9.net
    forward-addr: 1.1.1.1@853#cloudflare-dns.com
    forward-addr: 1.0.0.1@853#cloudflare-dns.com
```

The name after `#` is checked against each server's TLS certificate. DNSSEC
validation is on with Debian's package defaults (the validator module and the
root trust anchor in `/var/lib/unbound/root.key`, kept up to date by
`unbound-anchor`). Set `do-ip6: no` when the Pi has no IPv6 route to the
internet, or unbound wastes time on addresses it cannot reach.

Make systemd restart it whenever it stops:

```sh
sudo systemctl edit unbound
#   [Service]
#   Restart=always
#   RestartSec=2
sudo systemctl enable --now unbound
```

Check it:

```sh
dig @127.0.0.1 -p 5335 cloudflare.com +dnssec   # NOERROR, "ad" in the flags
dig @127.0.0.1 -p 5335 dnssec-failed.org        # SERVFAIL: validation works
ss -tn state established '( dport = :853 )'     # TLS connections to the resolvers
```

## 2. Point Pi-hole at it

Pi-hole v6 keeps its settings in `/etc/pihole/pihole.toml`. Make the local
resolver the **only** upstream:

```sh
sudo pihole-FTL --config dns.upstreams '["127.0.0.1#5335"]'
```

(or Settings → DNS in the web interface: untick every public server, add
`127.0.0.1#5335` as a custom upstream). Any other entry would be asked in
plain text some of the time.

## 3. The router: no fallback to the ISP

If the router's own resolver still knows the ISP's servers, devices that ask the
router can end up there. On RouterOS v7 (placeholder Pi-hole address):

```
/ip dns set servers=192.0.2.53,9.9.9.9
/ip dhcp-client set [find interface=ether1] use-peer-dns=no
/ip dns print        # dynamic-servers must be empty
```

`use-peer-dns=no` stops the WAN DHCP client from adding the ISP's resolvers as
`dynamic-servers`. The second static server is a last resort for when the Pi is
off; it is plain DNS to Quad9, not to the ISP. Hand out the Pi-hole address
(not the router) as the DNS server in the LAN DHCP networks if you can.

## 4. What `/dns` shows

Enable the `dns_privacy` plugin (see [config.example.yaml](../config.example.yaml)
and [PLUGINS](PLUGINS.md#dns_privacy)). `/dns` (also under 🧭 Menu → 🛡 Security):

- **Pi-hole upstream** — encrypted, or `UNENCRYPTED (<list>)`.
- **Encrypted resolver** — answers in N ms, or why not.
- **DNSSEC** — validating (signed name has the AD flag, `dnssec-failed.org`
  gives SERVFAIL) or not validating.
- **Encrypted connections** — how many TCP connections to port 853 are open.
- **Router fallback** — a warning when the ISP's DNS is back as a fallback
  (dynamic servers, or `use-peer-dns` on). Read-only: NetSentry never changes
  the router's DNS settings.
- One line about what the ISP can still see.
- `🕵 Who bypasses Pi-hole` — the devices that ask other resolvers (section 5).

Every two minutes a watchdog asks the resolver and Pi-hole. After two bad
readings in a row it sends one alert, and one message when it is back.

## 5. Who bypasses Pi-hole

Some devices ignore the DNS server DHCP hands them: smart TVs and phones with
a hard-coded `8.8.8.8`, browsers with DNS-over-HTTPS switched on, apps that
speak DNS-over-TLS. Pi-hole never sees those lookups, so it cannot filter them,
and the plain ones travel to the ISP unencrypted.

Every two minutes NetSentry reads the router's connection table once
(read-only) for flows to port 53, port 853, and port 443 of well-known public
DNS-over-HTTPS addresses. `/dns` → `🕵 Who bypasses Pi-hole` lists, for the
last 1, 7 or 30 days, each device with the kind of bypass, where it went, in
how many samples it was seen, when it is mostly active and when it was last
seen.

| Kind | What it means |
|---|---|
| 🔓 plain | Unencrypted DNS to a resolver other than Pi-hole: the ISP sees it, Pi-hole can't filter it |
| 🔐 DoT | DNS-over-TLS to someone else's resolver: encrypted, but Pi-hole can't filter it |
| 🌐 DoH | DNS-over-HTTPS to a public resolver: encrypted, but Pi-hole can't filter it |
| 💤 Tailscale off | A device asks Tailscale's DNS (100.100.100.100) while Tailscale is off: harmless, nothing leaves |

The first time a device shows up with plain DNS, DoT or DoH you get one
message (per device and kind). Tailscale off is listed, never alerted.

Tell it what is sanctioned, or Pi-hole itself shows up as a bypass
(placeholder addresses):

```yaml
- name: dns_privacy
  enabled: true
  config:
    allowed_resolvers: [192.0.2.53, 192.0.2.1]   # Pi-hole, the router's LAN address
    router_addresses: [192.0.2.1, 203.0.113.2]   # the router's own flows
    ignore_sources: [192.0.2.53]                 # the Pi-hole host, if its DoT crosses the router
```

The router's own DNS servers (`/ip dns servers`) count as sanctioned without
being listed. A device whose plain DNS a dst-nat rule already redirects to
Pi-hole is not counted. Counts are samples, not lookups: a short lookup
between two samples is missed, a long-lived DoT connection is seen in every
sample. Blocking or redirecting the bypass on the router is a separate
decision; NetSentry only reports.

## 6. The escape hatch

NetSentry runs without root, so switching Pi-hole's upstream goes through the
maintenance root helper (`deploy/netsentry-maintenance-helper.sh`, installed as
in [INSTALL](INSTALL.md)). It has two fixed words for this, with no arguments:

| Word | What the helper does |
|---|---|
| `dns-plain` | `pihole-FTL --config dns.upstreams '["9.9.9.9","149.112.112.112"]'` — DNS works again, the ISP can see the lookups |
| `dns-encrypted` | Asks 127.0.0.1:5335 for a name first; only if it answers, `pihole-FTL --config dns.upstreams '["127.0.0.1#5335"]'`. Otherwise it refuses and changes nothing |

In Telegram: the resolver alert has `🔓 Temporary unencrypted DNS`, which asks
for confirmation first. Once the resolver answers again, the recovery message
and `/dns` offer `🔒 Back to encrypted`. NetSentry never switches in either
direction by itself.

By hand, the same:

```sh
sudo pihole-FTL --config dns.upstreams '["9.9.9.9","149.112.112.112"]'   # escape
sudo pihole-FTL --config dns.upstreams '["127.0.0.1#5335"]'              # back
```

## Rollback

To undo the whole set-up:

```sh
sudo pihole-FTL --config dns.upstreams '["9.9.9.9","149.112.112.112"]'
sudo systemctl disable --now unbound
sudo rm /etc/unbound/unbound.conf.d/dot-forward.conf
```

On the router, `use-peer-dns=yes` brings the ISP's resolvers back if you want
them. Disable the `dns_privacy` plugin in `config.yaml` and restart NetSentry.
