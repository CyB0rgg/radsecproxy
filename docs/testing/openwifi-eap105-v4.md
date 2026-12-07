# The hub choosing among two connections of one operator: OpenWiFi AP and a lab edge, 3 December 2026

The operator realm in the configuration and log excerpts below is written as 4EXAMPLE:GB in place of the lab's own value.

Bench record for the identifier routing of this branch (`ReverseCoAIdentifierRouting`): a hub that holds
two RadSec connections for one Operator-Name realm and sends a CoA-Request or Disconnect-Request down the
one that has carried the identifier the request names, Operator-NAS-Identifier before NAS-Identifier before
an address, the most recent first, with the walk through the other connections as the net. Same day, same
boxes as `openwifi-eap105.md`; the AP's proxy now adds Operator-Name itself and mints the
Operator-NAS-Identifier, so the hub learns a value it did not create.

```mermaid
flowchart LR
    P[phone] -->|EAP| H[hostapd on the AP<br/>DAS 127.0.0.1:3799]
    H -->|UDP| E1[proxy on the AP<br/>adds Operator-Name + Operator-NAS-Identifier]
    T[eapol_test on a lab host<br/>NAS-Identifier store-2 / eap105-ukhq] -->|UDP| E2[lab edge<br/>a fleet block, adds the same]
    E1 -->|RadSec| HUB[hub<br/>two client blocks, ReverseCoAOperatorRealm, this branch]
    E2 -->|RadSec| HUB
    HUB -->|RadSec| IDP[FreeRADIUS 3.2.11<br/>coa-originate]
```

- Hub: this branch, `ReverseCoAIdentifierRouting` at its default (on), `LogLevel 5`; the AP's block a plain
  proxy of the realm (no `NASidentifier`, no `addOperatorNASIdentifier`), the lab edge's block likewise,
  both with `idleTimeout 180` and `tcpKeepalive on`, `ReverseCoATimeout 30`, `ReverseCoARetryOn403` off.
  Block order: the lab edge's block registered first, then the AP's; run 9 ran in that order only. The
  realm is a registry name (Operator-Name namespace 4), so the realm-name exclusion was not exercised.
- AP: Edgecore EAP105, OpenWiFi 5.2.0, stock hostapd with the Hotspot 2.0 code; this branch as the proxy on
  the AP (the `rewriteIn` that adds Operator-Name and the `addOperatorNASIdentifier` on the udp client block
  for hostapd, keyed by `ReverseCoATokenKey`).
- Lab edge: the October bench build, unchanged apart from a udp client block for the test host with
  `NASidentifier /^(store-|eap105-ukhq)/`, so one eapol_test run names any NAS the test needs. The NAS
  behind it for the CoA path is a 40-line responder that holds no sessions and answers every request
  with Error-Cause 503, which is what a store that does not have the session says.
- IDP: FreeRADIUS 3.2.11 as released (26 November), the reverse CoA tunnel's `mrd` raised from 20 to 100 s
  so the originator outlasts the hub's walk; radclient (timeout 100 s, one try) into `coa-originate`, which
  proxies the request down the hub's connection with the Proxy-To-Originating-Realm key.

The log line this branch adds says why a connection was chosen; it is quoted below as the hub wrote it.

## Runs (UTC)

1. **Disconnect with the Operator-NAS-Identifier** (17:23:16). Hub: `carried Operator-NAS-Identifier 16
   octets 3366343561313566.. 45 s ago, 1 of 2 connections carried it, 2 in the plan`. hostapd:
   `AP-STA-DISCONNECTED`, `stopped accounting session`. Disconnect-ACK at the originator in the same
   second, and the ACK from the hub now carries the originator's Proxy-State (51 octets where the 3 December
   morning run had 44), RFC 5176 section 3.1.
2. **Disconnect with NAS-Identifier only** (17:24:14). `carried NAS-Identifier "eap105-ukhq" 54 s ago, 1 of
   2 connections carried it`. ACK. The IDP's "include the NAS identification when no Operator-NAS-Identifier
   was recorded" is played by radclient here; the hub side of that sentence is what this run shows.
3. **Disconnect with NAS-IP-Address only** (17:26:18). hostapd reports `NAS-IP-Address 127.0.0.1`, which
   the hub does not learn (loopback), so: `no connection carried NAS-IP-Address 127.0.0.1, registration
   order, 2 of 2 in the plan`; the lab edge answered 502, the hub moved on, the AP's proxy matched the
   address of its hostapd client and delivered. ACK through the net, not the match.
4. **Wrong store** (17:36:48). After an eapol_test session through the lab edge with NAS-Identifier
   `store-2`: `carried NAS-Identifier "store-2" 102 s ago, 1 of 2 connections carried it`; the lab edge sent
   it to its NAS, which answered 503; relayed; the AP never saw the request. The walk ends on a 503 by
   design: it moves on after a 502, a 403 (with the option) or no answer only.
5. **Recency** (17:37:37 and 17:38:16). A second eapol_test session through the lab edge with the AP's own
   NAS-Identifier `eap105-ukhq`, so both connections carried it. By NAS-Identifier alone: `carried
   NAS-Identifier "eap105-ukhq" 19 s ago, 2 of 2 connections carried it` went to the lab edge (the more
   recent), 503, walk ended. After the phone re-authenticated through the AP: the same request went to the
   AP, `33 s ago`, ACK.
6. **Precedence** (17:37:40). Both carried the NAS-Identifier, only the AP carried the
   Operator-NAS-Identifier: with both in the request, the AP: `carried Operator-NAS-Identifier ... 58 s
   ago`. ACK, station dropped.
7. **Timeout failover** (17:29:40). Packets from the AP dropped at the hub (an nft rule for the duration):
   sent to the AP (`carried Operator-NAS-Identifier`), `no answer to reverse coa request id 5` at 17:30:11,
   the lab edge got a fresh request, answered 502, relayed: the originator saw a NAK with its Proxy-State
   after 31 s, never silence. Two earlier attempts of this run failed on the bench, not the code: the
   IDP's 20 s `mrd` gave up before the hub's 30 s timeout (raised to 100), and a radiusd restart in between
   dropped the IDP's key for the hub's connection so the IDP answered 502 itself until the next
   Access-Request.
8. **CoA-Request to hostapd** (17:25:23). hostapd honours one authorization change, the Hotspot 2.0
   Terms-and-Conditions filtering (WFA vendor 40808 type 9); with that attribute, flags 0, and the
   Operator-NAS-Identifier: CoA-ACK end to end, hostapd `HS20-T-C-FILTERING-REMOVE` for the station. Any
   other CoA content is answered 402 by hostapd, by its design.
9. **The AP's proxy reconnects** (17:38:46-17:39:10). The hub: `client eap105-ukhq gone with 2 identifiers`;
   a Disconnect with the Operator-NAS-Identifier before any re-authentication: no connection had carried
   it, the NAS-Identifier class fell to the lab edge (which had carried `eap105-ukhq` in run 5), 503, walk
   ended. After the phone re-authenticated: `carried Operator-NAS-Identifier ... 12 s ago`, ACK. With
   the Operator-NAS-Identifier forgotten on the reconnect, selection fell to the NAS-Identifier class and
   to the lab edge, the more recent carrier from run 5; the registration order was not reached. After
   re-authentication the Operator-NAS-Identifier class chose the AP.
10. **Controller push** (17:40:40). A no-op configuration push from the OpenWiFi controller rewrote the AP's
    radsecproxy UCI to an empty file and left no listeners (the renderer writes the whole set); restored
    from the saved copy, restarted, back in service in six seconds. The phone had left during the gap and
    the first Disconnect after the restore went, by NAS-Identifier, to the lab edge (503); see below for
    the repeat once a station was back.
11. **Hub restart** (17:39:53). Both proxies reconnected within eight seconds; a Disconnect before any
    re-authentication was answered 502 by the IDP itself (its key for the hub's connection died with the
    connection), so the hub's walk was not exercised; after re-authentication, ACK on the AP as in run 1.
    IDP-side behaviour, same as the morning record's finding 3.

Status-Server as a learning source was not reachable on this bench: the edges' own Status-Server carries
only a Message-Authenticator and the NAS behind the lab edge is udp; unit tests cover it. The cost of the
scan on a loaded hub is a unit measurement (50 connections with 4096 entries each: about 5 ms a request on
a laptop core); the two-connection bench says nothing about it.

## What the bench found

1. The hub learns a foreign Operator-NAS-Identifier and routes by it (runs 1, 6, 9); nothing in the hub's
   configuration names the AP's NAS any more.
2. A silent connection costs one `ReverseCoATimeout` and then the next connection answers (run 7); the
   originator's own deadline must be longer than that, which FreeRADIUS's default 20 s `mrd` is not.
3. A 503 from the most recent carrier of a duplicated NAS-Identifier ends the walk (runs 4, 5); the fix is
   a distinct NAS-Identifier per NAS, as the man page says.
4. hostapd's NAS-IP-Address is its loopback, so the address class never applies to an AP that runs its
   proxy on the same box; the NAS-Identifier and the Operator-NAS-Identifier do the work.
5. Every change of the OpenWiFi configuration from the controller removes the hand-written proxy
   configuration from the AP (run 10). Until the OpenWiFi schema carries the keys, the restore is part of
   every procedure that touches the controller.

## Run 15, 4 Dec 07:03Z: the final build, a phone on the air

The twin on the final build (service binary sha256 eab78b80, running since 18:20Z on 3 Dec without a
restart), the AP on cc3025df. The phone had rejoined the SSID at 02:26Z; its Access-Request at 01:17Z had
already taught the hub the AP connection's Operator-NAS-Identifier and NAS-Identifier under the realm.

Disconnect-Request from the IDP with Operator-NAS-Identifier, NAS-Identifier and Calling-Station-Id (run
label R10c-closing-disconnect-v4-final). Hub, 07:03:17:

    try_send_to_token_client: no nas carries the operator-nas-identifier
    try_send_to_realm_clients: realm 4EXAMPLE:GB, trying candidate 1 of 2
    send_coa_to_client: forwarding Disconnect-Request (id 67 -> 0) to client eap105-ukhq (10.144.0.11:41003):
      realm 4EXAMPLE:GB: carried Operator-NAS-Identifier 16 octets 3366343561313566.. 3 s ago,
      1 of 2 connections of the realm carried it, 2 in the plan
    forward_coa_response: Disconnect-ACK (id 0) from client eap105-ukhq answers request id 67 from server fr-coa

AP, same second: AP-STA-DISCONNECTED, "RADIUS: stopped accounting session"; the IDP's radclient got
Disconnect-ACK; the phone re-authenticated 3 s later under a new random address.

Disconnect-Request with NAS-Identifier and Calling-Station-Id only, no Operator-NAS-Identifier (label
R2c-disconnect-nasid-only-v4-final), 07:03:47:

    send_coa_to_client: forwarding Disconnect-Request (id 33 -> 1) to client eap105-ukhq (10.144.0.11:41003):
      realm 4EXAMPLE:GB: carried NAS-Identifier "eap105-ukhq" 27 s ago, 1 of 2 connections of the realm
      carried it, 2 in the plan
    forward_coa_response: Disconnect-ACK (id 1) from client eap105-ukhq answers request id 33 from server fr-coa

AP: AP-STA-DISCONNECTED, accounting stopped, phone back 3 s later. Both runs close the item left open in
run 10 (the Disconnect after the controller's push and the restore of the proxy configuration).

## Run 16, 4 Dec 08:25-08:48Z: a hostapd on its own TLS connection beside the access point

A second NAS of the same operator joined the hub directly: an OpenWrt box whose hostapd carries RADIUS
over TLS with reverse CoA on the same connection (two connections, one for authentication and one for
accounting), configured at the hub as a client block with `NASidentifier openwrt-nas-01`,
`ReverseCoAOperatorRealm` and `addOperatorNASIdentifier on`. The access point's proxy connection, the
lab edge and this NAS made four connections of the realm. The phone joined the OpenWrt SSID; the hub
learned the NAS-Identifier on both NAS connections from its forwarded requests, and minted the
Operator-NAS-Identifier for it.

- Disconnect with the NAS's Operator-NAS-Identifier: "operator-nas-identifier names a client connection",
  sent to the NAS, ACK at once (token path to a named NAS).
- Disconnect with NAS-Identifier only: "carried NAS-Identifier openwrt-nas-01 33 s ago, 2 of 4
  connections of the realm carried it, 4 in the plan", sent to the most recent of the two, ACK at once;
  the station deauthenticated and its accounting stopped in the same second.
- Proxy-State: the IDP's request was 100 octets, the hub sent 79 to the NAS (Proxy-State and
  Operator-Name removed for the final hop), the NAS answered 44 without it, the hub returned 51 to the
  IDP with the IDP's Proxy-State restored; the IDP's log shows it on the Disconnect-ACK.
- NAS silenced (a drop rule for the hub's address on the box, the TLS connections left standing):
  Disconnect by NAS-Identifier, no answer for the configured 35 s, "tried on the next candidate after
  no answer", which was the same NAS's second connection; the rule came off at 60 s, the NAS answered
  at 64 s and the hub relayed the ACK. The IDP had already given up at 60 s: FreeRADIUS's `mrc 5` with
  `irt 3`, `mrt 16` exhausts the retransmissions before the `mrd 100` duration. Two lessons for the
  man page and the bench: a NAS with separate authentication and accounting connections costs two
  waits before the walk reaches another box, and the originator's retransmission budget has to cover
  the whole walk, count as well as duration.
- A first attempt sent the access point's Operator-NAS-Identifier by mistake (wrong record in the
  IDP's detail log). The hub matched it to the access point, which did not answer for 30 s; the access
  point's own Disconnect-NAK arrived at 31 s, after this hub had expired the request and walked on,
  and was ignored. Three exact repetitions answered 503 at once; the access point's proxy logged
  nothing at level 4, so the one silence is unexplained. Two changes followed: the hub's wait on the
  access point and NAS blocks is now 35 s so a downstream proxy's own 502 after its 30 s arrives
  before this hub moves on, and the access point's proxy runs at log level 5 for the rest of the
  bench.
- Side observation on the OpenWrt hostapd, not on this proxy: when the hub restarted, hostapd lost its
  TLS connections and deauthenticated its station in the same second while reconnecting. The access
  point's proxy kept its station through the same restart.
