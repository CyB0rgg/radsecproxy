# OpenWiFi access point as the final hop: Edgecore EAP105, 3 December 2026

The operator realm in the configuration and log excerpts below is written as 4EXAMPLE:GB in place of the lab's own value.

Bench record for the Operator-Name-only series. The edge proxy of the reverse CoA path runs
on the access point itself, next to a stock hostapd, and bridges the request that arrives
down its own RadSec connection to the NAS's RFC 5176 Dynamic Authorization Server over UDP
on the loopback. No hostapd change.

```mermaid
flowchart LR
    P[phone] -->|EAP| H[hostapd<br/>DAS 127.0.0.1:3799]
    H -->|UDP 1812/1813| E[radsecproxy on the AP<br/>client hostapd: NASidentifier, CoAPort 3799]
    E -->|RadSec| HUB[hub<br/>client eap105: ReverseCoAOperatorRealm]
    HUB -->|RadSec| IDP[FreeRADIUS 3.2.x<br/>coa-originate]
```

- Access point: Edgecore EAP105, TIP OpenWiFi v5.2.0-rc2 (OpenWrt 25.12.5), hostapd 2025-03-10
  (qca-wifi-7 feed), managed by a self-hosted OpenWiFi gateway. The SSID's RADIUS servers are
  127.0.0.1:1812/1813 and dynamic-authorization is 127.0.0.1:3799, all from the controller's
  configuration schema; the proxy is this tree built as an OpenWrt package for aarch64_cortex-a53
  and run by the stock init script from the stock UCI file, the series' keys carried by
  `Include` files (the init script renders a fixed key list per block).
- Edge client block for the NAS: `type udp`, `host 127.0.0.1`, `NASidentifier eap105-ukhq`,
  `CoAPort 3799`, `ReverseCoAOperatorRealm 4EXAMPLE:GB`, `addOperatorNASIdentifier on`. Server
  block to the hub: `acceptReverseCoA on`, `statusServer on`.
- Hub: a client block for the AP placed before the site's catch-all block (a more specific host
  after a 0.0.0.0/0 block with a different tls block is rejected as masked), `NASidentifier`,
  `ReverseCoAOperatorRealm`, `addOperatorNASIdentifier on`.
- Originator: FreeRADIUS v3.2.x tip of 19 October with WITH_COA_TUNNEL, a `coa` listener whose
  recv-coa sets `Proxy-To-Originating-Realm := Operator-Name`; the inbound connection from the hub
  carries `Originating-Realm-Key` set in post-auth from the Access-Request's Operator-Name.

## Run (15:38:44 UTC)

radclient on the IDP's loopback: Disconnect-Request with Calling-Station-Id, NAS-Identifier,
Operator-Name `4EXAMPLE:GB`, Operator-NAS-Identifier as the hub stamped it on the session
(the 16-character string, not raw bytes), Event-Timestamp, Message-Authenticator.

```
IDP   Proxying request to home server 10.74.0.84 port 41021   (Proxy-State = 0xba35d910)
hub   handle_reverse_coa_request: received Disconnect-Request (id 96) from server fr-coa
hub   try_send_to_token_client: operator-nas-identifier names a client connection
hub   send_coa_to_client: forwarding Disconnect-Request (id 96 -> 0) to client eap105-ukhq (nas)
AP    hostapd: phy5g-ap1: AP-STA-DISCONNECTED 7e:74:dd:b2:19:42
AP    hostapd: STA 7e:74:dd:b2:19:42 RADIUS: stopped accounting session A04E29E2EDF495D3
hub   forward_coa_response: Disconnect-ACK (id 0) from client eap105-ukhq answers request id 96 from server fr-coa
IDP   Received Disconnect-ACK Id 96 from 10.74.0.84:41021
```

120 ms from the originator's send to its ACK. The phone re-associated three seconds later
under a new randomised address, Accounting-Start, session live again.

## What the bench found

1. **Proxy-State at the final hop.** hostapd's DAS refuses any attribute outside its list and
   answered the first two attempts with Error-Cause 401 Unsupported-Attribute ("DAS: Unsupported
   attribute 33"). The MikroTik of the October runs tolerated the attribute, so the series never
   saw it. The final hop now strips Proxy-State from what it hands a NAS and puts the originator's
   copy back on the answer (`strip_proxy_state()` in send_coa_to_client(), the restore in
   answer_pending_request()), as rfc 5176 2.3 asks of a proxy. A `rewriteOut` on the client
   block does not reach this path and is not the fix.
2. **Message-Authenticator on the originator's listener.** The 19 October FreeRADIUS tip drops a
   Disconnect-Request without Message-Authenticator silently at the default log level. Released
   3.2.11 (25 October commit) does not require it on CoA/Disconnect. Not a finding against the
   series.
3. **The realm key binds on Access-Request only.** After an IDP restart no Disconnect is routable
   ("Proxy-Request-Not-Routable") until a station authenticates again over the hub's new
   connection; accounting alone does not bind it on that configuration.
4. **Randomised station addresses.** Android used a new MAC for every association on this
   network; each Disconnect must take the latest Calling-Station-Id.
