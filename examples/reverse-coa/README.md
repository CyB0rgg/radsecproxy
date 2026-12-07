# reverse-coa-poc

A branch for implementers who want to try reverse CoA (draft-ietf-radext-reverse-coa,
RFC 8559 routing) in radsecproxy before it is merged upstream.

## What is on this branch

- The code of the upstream pull requests
  [#206](https://github.com/radsecproxy/radsecproxy/pull/206) (CoA proxying by Operator-Name) and
  [#186](https://github.com/radsecproxy/radsecproxy/pull/186) (reverse CoA), plus the
  Operator-Name-only series on top of #186's reverse CoA commit: routing by Operator-Name
  alone, a value naming the NAS, sibling proxies, the error causes, the hub walking a realm,
  and the hub ordering that walk by the identifiers each connection has carried.
  The series itself, as offered to the pull-request author, is branch `reverse-coa-series`
  on this fork; this branch carries the same code with the files below on top.
- `examples/reverse-coa/`: configuration for the two proxy roles and a RouterOS snippet.
- `docs/testing/`: bench records against real NAS equipment.
- `tools/coaprobe.py`: a small originator for CoA-Request and Disconnect-Request, to test
  without a RADIUS server that can send CoA.
- `.github/workflows/build.yml`: builds x86_64 binaries and packages them.

When the upstream pull requests move, this branch is rebased onto their new heads. Builds
carry the commit they were made from.

## Getting a build

Every push builds two packages, one on Ubuntu 22.04 (runs on Ubuntu 22.04 or later and
Debian 12 or later) and one on Rocky Linux 9 (RHEL, Rocky, Alma, CentOS Stream 9). They are
attached to the workflow run under Actions, and to a release for every tag named
`reverse-coa-poc-*`.

Each package contains `bin/radsecproxy`, `bin/radsecproxy-hash`, the man pages, the
examples, the testing records and a `BUILD.txt` with the commit and build host details.
The binaries link OpenSSL dynamically; install `libssl3` (Debian/Ubuntu) or `openssl-libs`
(RHEL family) if it is not already there.

The build runs `make check` (the unit tests, including the CoA and reverse CoA suites)
and fails if any test fails.

## Roles

Reverse CoA needs the two proxies on the path to agree on one thing: the ANP-side proxy
marks each request with Operator-Name and a keyed Operator-NAS-Identifier on the way up,
and routes a CoA back down by the same values. See:

- `idp-proxy.conf`: the proxy nearest the home RADIUS server (IDP, or a hub). It accepts
  CoA from a local originator and sends it down the connection of the ANP proxy whose
  `ReverseCoAOperatorRealm` matches the Operator-Name.
- `anp-proxy.conf`: the proxy nearest the NAS. It keeps the NAS's RadSec connection and
  delivers the CoA on it. For hostapd as the NAS, use the RADIUS/TLS reverse CoA series
  posted to the hostap mailing list in October 2026; stock hostapd has no reverse CoA.
- `anp-proxy-udp-nas.conf`: the client block for a NAS that has no reverse CoA of its own;
  the last hop is then an ordinary RFC 5176 request on UDP 3799, sent again every 5 seconds
  until the NAS answers or `ReverseCoATimeout` passes.
- `anp-edge1.conf` and `anp-edge2.conf`: a site with two proxies, each taking NAS
  connections and each connected to the hub. The hub sends a CoA down either connection;
  the proxy that gets it delivers to its own NAS or hands the request to the other over a
  link between the two (`ReverseCoASibling` on a `client` and a `server` block on each
  side), once. The hub needs no knowledge of which proxy holds which NAS. With more
  than one sibling, a 403 from one moves the request to the next; at a hub, a 502 from
  one proxy of a realm moves it to the next (`ReverseCoARetryOnNak`, on by default), and
  a 403 too with `ReverseCoARetryOn403` (off by default), for a realm whose sites have no
  link between their proxies. The hub also remembers which connection carried which
  Operator-NAS-Identifier, NAS-Identifier and address, under the realm, and sends a
  CoA to the connection that carried the identifier the request names first, the most
  recent of them first (`ReverseCoAIdentifierRouting`, on by default; `log` for a week at
  `LogLevel 4` before switching a running hub, the notice lines ending in DIFFERS are the
  requests it would route elsewhere; `off` for the old order; each change is a restart);
  the walk through the other connections stays as the net. A connection that died
  unnoticed is preferred for what it carried until `idleTimeout` closes it, so every such
  block gets `tcpKeepalive`.
  Run on the bench with a RouterOS HotSpot behind two edges:
  `docs/testing/two-edge-site.md`.
- `single-proxy.conf`: no ANP-side proxy; the NAS connects straight to the proxy in front
  of the home RADIUS server. The NAS block and the originator block in one instance. Tested
  in `docs/testing/mikrotik-routeros-single-proxy.md`.
- `routeros.rsc`: the RouterOS side, as used in `docs/testing/mikrotik-routeros-hotspot.md`.
- `ap-proxy-on-box.conf`: the proxy on the access point itself, next to a stock hostapd
  (OpenWrt, OpenWiFi). hostapd talks UDP to it on the loopback and the last hop of a CoA is
  an RFC 5176 request to hostapd's own DAS on 127.0.0.1:3799; Proxy-State, which hostapd
  refuses, is left out on that hop and put back on the answer. Tested in
  `docs/testing/openwifi-eap105.md`.
- `hub-identifier-routing.conf`: a hub with many connections for one operator (access points
  with their own proxy, site edges, NASes speaking RadSec directly), routing each CoA by the
  identifiers the connections have carried; see "Identifier routing at a hub" below. Tested in
  `docs/testing/openwifi-eap105.md`.

Replace every `<...>` placeholder. The two `ReverseCoATokenKey` values must be the same.
A client block with `acceptCoA` gets `DuplicateInterval 255`, the option's maximum: RFC 5176
section 6.3 wants the stale Event-Timestamp window the same as the duplicate detection
window and suggests 300 seconds, which the 8-bit option cannot hold, and a request of its
own answered through the reverse routes must outlive `ReverseCoATimeout`.

## NASidentifier: one NAS per block, or a fleet

A client block is a NAS, not a proxy, when it has `NASidentifier`:

- `NASidentifier <literal>`: the block is that one NAS; a request naming it by
  NAS-Identifier or Operator-NAS-Identifier, or by NAS-IP-Address equal to the
  connection's address, is delivered on it.
- `NASidentifier /regexp/`: the block is a fleet, typically many NASes on one client
  certificate behind one `host 0.0.0.0/0` block. Each connection is the NAS whose own
  NAS-Identifier (admitted by the regexp) it has sent in its requests, or, when a
  NAS-Identifier is missing on either side, whose NAS-IP-Address it has sent. A
  connection that has sent no request carrying its NAS identification since it was
  established matches nothing yet; Status-Server packets are not used for this. Two NASes on one
  certificate and one address that also send the same NAS-Identifier cannot be told
  apart.

The Operator-NAS-Identifier added on the way up names the NAS: a keyed hash, under
`ReverseCoATokenKey`, of the certificate identity and of the NAS-Identifier the NAS
sends (its NAS-IP-Address when it sends none). The same NAS gets the same value on
every connection, from every address, on every proxy with the key, so a fleet on one
certificate gets one value per box and a CoA still reaches a box that reconnected.
Two boxes on one certificate sending the same NAS-Identifier share a value; give them
distinct identities. A NAS that names itself by NAS-Identifier in authentication and
by address only in accounting has a value per name; the connection keeps both and a
CoA carrying either reaches it. A UDP NAS is named by the address it reports.
When several connections carry the same value, the NAS the
request names wins, then the connection that sent a request most recently. The proxy keeps no record
of which connection a session was seen on; a hub with several proxies registered for
one realm orders them by the identifiers they have carried, below.

## Identifier routing at a hub

A hub with several connections for one Operator-Name realm (`ReverseCoAIdentifierRouting`,
on by default) remembers, per proxy connection and under the realm, what that connection
has carried, and sends a CoA-Request or Disconnect-Request to the best match first:

- Learned from the Access-Request and Accounting-Request a proxy connection forwards, as
  forwarded, after `rewriteIn` and the server's `rewriteOut`: the Operator-NAS-Identifier (first instance, up to 64 octets), the
  NAS-Identifier (not when it is the realm name a visited proxy puts there), the
  NAS-IP-Address and NAS-IPv6-Address (not loopback, link-local, unspecified or
  multicast). Each value carries the time of the last packet that carried it.
- Precedence: a connection that carried the request's Operator-NAS-Identifier, then its
  NAS-Identifier, then its address; within one class the most recent carrier first; then
  the rest of the realm in registration order. The walk to the next candidate after a 502,
  no answer, or a 403 with `ReverseCoARetryOn403` stays as before; a 503 ends it.
- Status-Server packets are answered and not used for routing (RFC 5997 section 1).
- Entries are discarded when the connection closes. A connection is learned again from
  its first forwarded request, so a CoA that arrives after a reconnection and before that
  request goes to the realm's proxies in registration order. At most 4096 per connection.
- NAS blocks (`NASidentifier`, `addOperatorNASIdentifier`, udp) and siblings do not learn;
  a NAS block is matched by its configuration, and a NAS the request does not name is
  left out of the candidates.
- `log`: learn and report which connection would be chosen, route as before; at
  `LogLevel 4` the line of every request sent gives the connection it went to and why,
  and a notice ending in `DIFFERS` marks a request the order would change. `off`: neither.
  Each change is a restart.
- Set `tcpKeepalive on` on every such block: a connection that died unnoticed is preferred
  for everything it carried until `idleTimeout` closes it.
- The originator must wait for the walk: up to 8 candidates at `reverseCoATimeout` each.
  FreeRADIUS 3.2.11 as originator waits its `coa` `mrd`, 30 seconds by default and at most
  60, and does not send the request again over a TLS or TCP connection: with
  `reverseCoATimeout 35`, `mrd 60` covers one silent candidate, the default none.

What the originator (the home RADIUS server) must send: Operator-Name, the echoed
Operator-NAS-Identifier, and the NAS identification of RFC 5176 section 3
(NAS-Identifier and NAS-IP-Address as the NAS sent them), all available from the
accounting. A FreeRADIUS originator sends a CoA down the hub's connection only when that
connection holds the realm's key: set `control:Originating-Realm-Key` from Operator-Name in
`accounting` as well as in `post-auth`, or a new connection carries no CoA until somebody
authenticates over it. See `docs/testing/openwifi-eap105.md`.

## Feedback

Please report what you tested, with the NAS make and firmware version, the radsecproxy log
at log level 4 for the CoA exchange, and the NAS's own log. Issues on this fork are fine;
for anything that is a bug in the proposed code itself, the upstream pull requests are the
right place.
