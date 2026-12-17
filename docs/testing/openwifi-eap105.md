# Reverse CoA through a hub to an OpenWiFi access point (Edgecore EAP105)

Bench record for this branch. Last run on 17 December 2026, with the release
`reverse-coa-poc-20261217`. In that release the order of the candidates changed: clients with a
literal realm are now tried before the ones with a regexp.

Realm, names and addresses are the lab's own: Operator-Name `4IRONWIFI:US`, the access point's NAS-Identifier
`eap105-ukhq`, the hub at 10.74.0.84, the IDP at 10.74.0.62, the access point at 10.144.0.11.
Secrets and keys are left out.

## Path

```mermaid
flowchart LR
    P[phone] -->|EAP-TTLS| H[hostapd on the AP<br/>DAS 127.0.0.1:3799]
    H -->|UDP 1812/1813| A[radsecproxy on the AP<br/>adds Operator-Name and Operator-NAS-Identifier]
    A -->|RadSec| HUB[hub radsecproxy]
    E[lab-edge, a proxy] -->|RadSec| HUB
    G[gl-be10000-01, a NAS] -->|RadSec| HUB
    HUB -->|RadSec| IDP[FreeRADIUS 3.2.11]
```

Authentication and accounting go from left to right. A CoA-Request or Disconnect-Request goes
the other way. radclient on the IDP sends it to the `coa-originate` listener, and FreeRADIUS
sends it down the hub's connection. The hub picks one of its connections for the realm. The
access point's proxy hands the request to hostapd's Dynamic Authorization Server on the loopback,
and the answer comes back the same way.

## Builds

- Access point: Edgecore EAP105, TIP OpenWiFi v5.2.0-rc2 (OpenWrt 25.12.5), managed by a
  self-hosted OpenWiFi controller. The proxy is this branch built as an OpenWrt package
  (`radsecproxy-coa`, OpenWrt 25.12 SDK). hostapd is the qca-wifi-7 feed build with the bench's
  own patches, one of which applies `WISPr-Bandwidth-Max-Down/Up` from a CoA-Request. A stock
  hostapd DAS accepts a Disconnect-Request and, in a CoA-Request, the Hotspot 2.0
  Terms-and-Conditions filtering attribute; it refuses other attributes such as the WISPr ones.
  The reverse CoA path does not depend on the bench patches.
- Hub: this branch on CentOS Stream 9, `LogLevel 5`, run by systemd in the foreground, so the log
  is in the journal. System crypto policy `DEFAULT:PQ`.
- IDP: FreeRADIUS 3.2.11 as released (tag `release_3_2_11`, 6f62142), built with
  `CFLAGS += -DWITH_COA_TUNNEL` in Make.inc, on CentOS Stream 9 with the system crypto policy
  `DEFAULT:PQ`.
- The hub and access point builds log the key exchange group of each TLS connection, so the log
  shows whether a hop uses a hybrid post-quantum group.

## Configuration

### Access point

The controller renders the proxy configuration from the radius proxy service of the bench's
ucentral-schema extension into `/etc/config/radsecproxy`, and the init script writes
`/var/etc/radsecproxy.conf` from it:

```
ListenUDP "localhost:1812"
ListenUDP "localhost:1813"
ReverseCoATokenKey <key>
tls 'tls0' {
    CACertificateFile "/tmp/ucentral/~1services~1radius_proxy/ca0"
    certificateFile "/tmp/ucentral/~1services~1radius_proxy/cert0"
    certificateKeyFile "/tmp/ucentral/~1services~1radius_proxy/key0"
}
rewrite 'operator_name' {
    addAttribute "126:'4IRONWIFI:US"
}
client 'client' {
    host "localhost"
    type "udp"
    secret <secret>
    rewriteIn "operator_name"
    NASidentifier "eap105-ukhq"
    CoAPort "3799"
    ReverseCoAOperatorRealm "4IRONWIFI:US"
    addOperatorNASIdentifier on
}
server 'server0' {
    host "10.74.0.84"
    port "2093"
    type "tls"
    secret <secret>
    tls "tls0"
    matchCertificateAttribute "CN:/^dlt-lab-idp$/"
    certificateNameCheck off
    statusServer on
    acceptReverseCoA on
}
realm '*' {
    server "server0"
    accountingServer "server0"
}
```

- hostapd's RADIUS servers are 127.0.0.1:1812/1813 and its DAS is 127.0.0.1:3799.
- The proxy adds Operator-Name and its own Operator-NAS-Identifier to every request from hostapd.
  With `ReverseCoATokenKey` the Operator-NAS-Identifier is derived from the NAS, so it stays the
  same across reconnections and restarts.
- A request that comes down the server connection with that Operator-NAS-Identifier, or naming
  `eap105-ukhq`, goes to hostapd on UDP 3799 with Operator-Name, Operator-NAS-Identifier and
  Proxy-State removed. Proxy-State is put back on the answer.

### Hub

```
LogLevel        5
ReverseCoATokenKey <key>

client eap105-ukhq {
    type tls
    host 10.144.0.11
    tls bench-ap
    secret <secret>
    CertificateNameCheck off
    matchCertificateAttribute CN:/^eap105-ukhq$/
    rewriteIn addrealm9437
    ReverseCoAOperatorRealm 4IRONWIFI:US
    reverseCoATimeout 35
    idleTimeout 180
    tcpKeepalive on
}

server fr-coa {
    type tls
    host 10.74.0.62
    port 2083
    secret <secret>
    tls frcoa
    CertificateNameCheck off
    matchCertificateAttribute CN:/^radius-coa-dev-01$/
    statusServer on
    acceptReverseCoA on
    rewriteOut strip9437
}

realm /@coa\.lab@realm9437$/ {
    server fr-coa
    accountingServer fr-coa
}
```

- The access point's block is a proxy of the realm: no `NASidentifier`, no
  `addOperatorNASIdentifier`. The hub learns the access point's identifiers from its requests.
- `lab-edge` has a block of the same shape. `gl-be10000-01` is configured as a NAS of the realm
  (`NASidentifier gl-be10000-01`, `addOperatorNASIdentifier on`), so the hub knows it by its
  configuration and learns nothing from it. That makes three connections for the realm. A NAS
  the request does not name is left out of the candidates, which is why the route lines below
  read `1 of 3 connections match, 2 candidates`.
- `reverseCoATimeout 35` is longer than the 30 s default of the proxy behind it, so that proxy's
  own 502 arrives before the hub moves on.
- `ReverseCoAIdentifierRouting` is at its default, `on`.
- The `addrealm9437` and `strip9437` rewrites are only the lab's realm routing to the IDP.

### IDP

```
listen {
    ipaddr = *
    port = 2083
    type = auth+acct+coa
    proto = tcp
    virtual_server = coa-hub
    clients = radsec
    coa {
        irt = 3
        mrt = 16
        mrc = 5
        mrd = 100
    }
    tls { ... require_client_cert = yes }
}

server coa-hub {
    ...
    accounting {
        coa_detail
        if (&Operator-Name) {
            update control {
                &Originating-Realm-Key := "%{Operator-Name}"
            }
        }
        ok
    }
    post-auth {
        if (&Operator-Name) {
            update control {
                &Originating-Realm-Key := "%{Operator-Name}"
            }
        }
        ...
    }
}

listen {
    type = coa
    ipaddr = *
    port = 3799
    virtual_server = coa-originate
}

server coa-originate {
    recv-coa {
        if (!&Operator-Name) {
            update reply {
                &Error-Cause := Missing-Attribute
            }
            reject
        }
        update control {
            &Proxy-To-Originating-Realm := &Operator-Name
        }
        ok
    }
    send-coa {
        ok
    }
}
```

- FreeRADIUS sends a CoA down a RadSec connection only when that connection holds a key equal to
  the request's `Proxy-To-Originating-Realm`. A connection gets a key in two ways: FreeRADIUS
  replies on it to a request that has `control:Originating-Realm-Key` set (tls_listen.c), or it
  receives a Status-Server carrying `Operator-Name = "+<realm>"` (listen.c,
  `listener_coa_update`). radsecproxy's Status-Server carries no Operator-Name, so on this bench
  only the first way applies. The keys are dropped when the connection closes.
- Set the key in `accounting` as well as in `post-auth`. With `post-auth` only, a new connection
  from the hub (after a hub or IDP restart, or any reconnection) holds no key until somebody
  authenticates over it. Until then the IDP answers every CoA for the realm itself and nothing
  reaches the hub. With the key set in `accounting`, the first Accounting-Request for the realm on
  the new connection is enough, from any user of the realm.
- FreeRADIUS 3.2.11 limits `mrd` to 60 and logs `Ignoring "coa_mrd = 100", forcing to
  "coa_mrd = 60"` at start. It does not send a CoA again over a RadSec connection; it waits `mrd`
  seconds for the answer. `irt`, `mrt` and `mrc` do not apply here.

## How the hub picks the connection

### What a connection records

A client block that is a proxy of a realm records what each of its connections carries in
Access-Request and Accounting-Request packets. A proxy of a realm here means
`ReverseCoAOperatorRealm` set, no `NASidentifier`, no `addOperatorNASIdentifier`, not udp, and
`ReverseCoAIdentifierRouting` not `off`. The values recorded are the Operator-NAS-Identifier, the
NAS-Identifier, the NAS-IP-Address and the NAS-IPv6-Address, under the realm of the request's
Operator-Name, and only for a realm the block is registered for. They are taken as forwarded,
after `rewriteIn` and the server's `rewriteOut`.

Not recorded: a NAS-Identifier equal to the realm name (RFC 8559 section 3.4); an address that is
unspecified, loopback, link-local or multicast; an Operator-NAS-Identifier over 64 octets.
Status-Server packets are answered and not used for routing (RFC 5997 section 1).

Every request that carries a value again updates the time it was last seen on that connection.
Everything a connection carried is discarded when it closes. By default a connection keeps at
most 4096 values; past that the oldest address goes first, then the oldest NAS-Identifier, and an
Operator-NAS-Identifier last. `ReverseCoAMaxIdentifiers` sets another limit, 64 to 16384.

### Choosing

For a CoA-Request or Disconnect-Request:

1. An Operator-NAS-Identifier this proxy issued itself (`addOperatorNASIdentifier`) sends the
   request to that NAS.
2. Otherwise the hub lists up to 8 candidates for the request's realm: first the clients with a
   literal realm, then the ones with a regexp. In each of the two groups the connections that carried
   an identifier in the request come first: Operator-NAS-Identifier, then NAS-Identifier, then
   address, and within one class the connection that carried it most recently. In the request,
   an address that would not be recorded is not used for matching, so an unroutable
   NAS-IP-Address leaves the NAS-IPv6-Address beside it to decide. The other proxies of the
   group follow in the order they registered. A NAS block that the
   request does not name is left out.
3. The candidates are tried one after the other. The hub moves to the next one after a 502, or
   after no answer within `reverseCoATimeout`; `ReverseCoARetryOnNak off` stops both. With
   `ReverseCoARetryOn403` it also moves on after a 403. Any other answer, a 503 included, is
   returned to the originator and no further candidate is tried.

After a reconnection a connection matches nothing until its next Access-Request or
Accounting-Request. A CoA in that gap still goes to the realm's proxies in registration order,
and reaches the access point once the candidates before it have answered 502 or timed out.

## Log lines

At `LogLevel 5`, as the hub on this bench writes them (journal prefix removed). A CoA-Request
from the 13:35:37 run:

```
remember_identifier: client eap105-ukhq, realm 4IRONWIFI:US: Operator-NAS-Identifier 16 octets 6230333039326631..
remember_identifier: client eap105-ukhq, realm 4IRONWIFI:US: NAS-Identifier "eap105-ukhq"
handle_reverse_coa_request: received CoA-Request (id 167) from server fr-coa
try_send_to_token_client: Operator-NAS-Identifier not issued by this proxy, routing by realm
try_send_to_realm_clients: realm 4IRONWIFI:US, trying candidate 1 of 2
send_coa_to_client: forwarding CoA-Request (id 167 -> 0) to client eap105-ukhq (10.144.0.11:45651): realm 4IRONWIFI:US: route by Operator-NAS-Identifier 16 octets 6230333039326631.. 22 s ago, 1 of 3 connections match, 2 candidates
forward_coa_response: CoA-ACK (id 0) from client eap105-ukhq answers request id 167 from server fr-coa
```

Connections coming up at the hub on the build that logs the group. The hub restarted at
14:29:56 and all four of its connections, including the one to the IDP, agreed on the same
group; the access point's reconnection on its own new build at 14:35:09 logged the same:

```
tlsservernew: TLS connection from 10.144.0.11, client eap105-ukhq, subject CN=eap105-ukhq,O=DLT lab bench, TLSv1.3 with cipher TLS_CHACHA20_POLY1305_SHA256, group X25519MLKEM768 up
tlsconnect: TLS connection to fr-coa (10.74.0.62 port 2083), subject CN=radius-coa-dev-01,O=DLT lab bench, TLSv1.3 with cipher TLS_AES_256_GCM_SHA384, group X25519MLKEM768 up
```

The access point's proxy reconnecting, at 13:32:53:

```
unregister_reverse_coa_client: client eap105-ukhq unregistered from realm 4IRONWIFI:US
reverse coa: client eap105-ukhq (10.144.0.11:43727) gone with 2 identifiers
register_reverse_coa_client: client eap105-ukhq registered for realm 4IRONWIFI:US
```

- `remember_identifier` is logged when a value is first recorded on a connection, not on every
  update.
- An Operator-NAS-Identifier is printed as its length and its first 8 octets in hex.
- When nothing matches, the forwarding line reads `realm R: no connection matches <identifiers>,
  registration order, <k> candidates of <n> connections`. An address that is not used for
  matching is shown with `(not a key)`.
- With `ReverseCoAIdentifierRouting log`, the line says which connection registration order
  selects and which one identifier routing would select. At log level 3 there is a notice ending
  in `DIFFERS` when the two differ.
- When a request moves to the next candidate: `forward_coa_response: request id N tried on the
  next candidate after Error-Cause C from client X`, or `handle_expired_reverse_coa: request id N
  tried on the next candidate after no answer`.

## Run of 7 December 2026, build 55c2f05

All times UTC. Hub, access point and IDP as above, and a phone on the access point's SSID. The
CoA and Disconnect were sent from the IDP with Calling-Station-Id, NAS-Identifier, Operator-Name
and the Operator-NAS-Identifier from the IDP's accounting record.

1. Hub restarted on the new build at 13:27:39. `eap105-ukhq`, `gl-be10000-01` and `lab-edge`
   connected again and registered for `4IRONWIFI:US` at 13:27:41.
2. Access point package upgraded and its proxy restarted at 13:32:53. The hub logged `client
   eap105-ukhq (10.144.0.11:43727) gone with 2 identifiers`, registered it again at 13:32:54,
   and recorded the Operator-NAS-Identifier and NAS-Identifier from the access point's next
   request at 13:33:22.
3. The phone authenticated again at 13:34:15: Access-Accept and an Accounting-Request in the same
   second.
4. CoA-Request with a bandwidth change at 13:35:37:

   ```
   hub  handle_reverse_coa_request: received CoA-Request (id 167) from server fr-coa
   hub  try_send_to_token_client: Operator-NAS-Identifier not issued by this proxy, routing by realm
   hub  try_send_to_realm_clients: realm 4IRONWIFI:US, trying candidate 1 of 2
   hub  send_coa_to_client: forwarding CoA-Request (id 167 -> 0) to client eap105-ukhq (10.144.0.11:45651): realm 4IRONWIFI:US: route by Operator-NAS-Identifier 16 octets 6230333039326631.. 22 s ago, 1 of 3 connections match, 2 candidates
   AP   hostapd: phy5g-ap1: STA aa:9a:c0:30:91:b4 RADIUS: CoA: bandwidth changed to 50000000/50000000 (up/down)
   hub  forward_coa_response: CoA-ACK (id 0) from client eap105-ukhq answers request id 167 from server fr-coa
   ```

   The 22 s is the access point's Accounting-Request at 13:35:15.
5. Disconnect-Request at 13:37:02:

   ```
   hub  send_coa_to_client: forwarding Disconnect-Request (id 98 -> 1) to client eap105-ukhq (10.144.0.11:45651): realm 4IRONWIFI:US: route by Operator-NAS-Identifier 16 octets 6230333039326631.. 47 s ago, 1 of 3 connections match, 2 candidates
   AP   hostapd: phy5g-ap1: AP-STA-DISCONNECTED aa:9a:c0:30:91:b4
   AP   hostapd: phy5g-ap1: STA aa:9a:c0:30:91:b4 RADIUS: stopped accounting session C4759A4E4DAE405C
   hub  forward_coa_response: Disconnect-ACK (id 1) from client eap105-ukhq answers request id 98 from server fr-coa
   ```

   The phone associated again at 13:37:05, with the same address, and authenticated with
   EAP-TTLS.
6. Hub restarted at 13:37:31. The three connections registered again at 13:37:33. Until 13:38:05
   the hub's new connection to the IDP carried only Status-Server; at 13:38:05 the access point's
   Accounting-Request went through and the hub recorded its identifiers.
7. CoA-Requests at 13:37:50 and 13:40:00, with the IDP setting the key in `post-auth` only. The
   IDP answered both with a NAK itself; the hub received neither. The first came before any
   request on the new connection and would have failed either way. The second came after two
   Accounting-Requests, with no authentication on the connection: that is the gap.
8. Key set in `accounting` too, IDP restarted at 13:41:36. The hub connected again at 13:41:38,
   the access point's Accounting-Request at 13:42:05 put the key on the connection, and with no
   authentication on it:

   ```
   hub  send_coa_to_client: forwarding CoA-Request (id 177 -> 0) to client eap105-ukhq (10.144.0.11:34123): realm 4IRONWIFI:US: route by Operator-NAS-Identifier 16 octets 6230333039326631.. 20 s ago, 1 of 3 connections match, 2 candidates
   AP   hostapd: phy5g-ap1: STA aa:9a:c0:30:91:b4 RADIUS: CoA: bandwidth changed to 50000000/50000000 (up/down)
   hub  forward_coa_response: CoA-ACK (id 0) from client eap105-ukhq answers request id 177 from server fr-coa
   ```

## Run of 10 December 2026, build 55c2f05, the access point behind the controller

All times UTC. The hub ran this branch built from commit 55c2f05 (binary sha256 faef8c9e657b5318).
The bench had changed since 7 December: the access point no longer connects to the hub itself. Its
RADIUS goes through the RADIUS proxy of the OpenWiFi controller, a lab build that adds Operator-Name
and an Operator-NAS-Identifier of its own, and that proxy holds the connection to the hub (client
block `owgw-01`, NAS-Identifier `openwifi.wlan.local`). The hub had three connections for the realm:
`owgw-01`, `lab-edge` and the NAS `gl-be10000-01`. `lab-edge` registered first.

Behind `lab-edge` a test NAS answered every request with Error-Cause 503. An Access-Request sent
through `lab-edge` with a chosen NAS-Identifier put that identifier on its connection at the hub.
The requests came from the IDP as before, except the last one.

1. Hub restarted on the build at 10:00:41. The three connections registered by 10:01:03. The phone's
   Accounting-Request at 10:01:08 gave the hub the Operator-NAS-Identifier and the NAS-Identifier of
   `owgw-01`.
2. CoA-Request with the Operator-NAS-Identifier, 10:02:00. CoA-ACK in the same second.

   ```
   hub  send_coa_to_client: forwarding CoA-Request (id 71 -> 0) to client owgw-01 (10.144.0.210:41352): realm 4IRONWIFI:US: route by Operator-NAS-Identifier 28 octets 70334d464d635279.. 52 s ago, 1 of 3 connections match, 2 candidates
   hub  forward_coa_response: CoA-ACK (id 0) from client owgw-01 answers request id 71 from server fr-coa
   ```
3. No answer, then the next connection, 10:02:10. A CoA-Request with the NAS-Identifier and no
   Operator-NAS-Identifier went to `owgw-01`. The controller's proxy did not answer it (see the
   findings). After `reverseCoATimeout` the hub sent a fresh request to `lab-edge`, which answered
   502, and the originator got that NAK 36 s after it sent the request.

   ```
   hub  send_coa_to_client: forwarding CoA-Request (id 55 -> 1) to client owgw-01 (10.144.0.210:41352): realm 4IRONWIFI:US: route by NAS-Identifier "openwifi.wlan.local" 2 s ago, 1 of 3 connections match, 2 candidates
   hub  expire_reverse_coa_rqs: no answer to reverse coa request id 1 from client owgw-01
   hub  send_coa_to_client: forwarding CoA-Request (id 55 -> 0) to client lab-edge (10.74.0.60:34767)
   hub  handle_expired_reverse_coa: request id 55 tried on the next candidate after no answer
   hub  forward_coa_response: CoA-NAK (id 0) from client lab-edge with Error-Cause 502
   ```
4. No match, registration order, 10:02:47. A CoA-Request with only `NAS-IP-Address 127.0.0.1` went to
   `lab-edge`, the first to register. Its test NAS answered 503 and the hub relayed that.

   ```
   hub  send_coa_to_client: forwarding CoA-Request (id 16 -> 1) to client lab-edge (10.74.0.60:34767): realm 4IRONWIFI:US: no connection matches NAS-IP-Address 127.0.0.1 (not a key), registration order, 2 candidates of 3 connections
   hub  forward_coa_response: CoA-NAK (id 1) from client lab-edge with Error-Cause 503
   ```
5. 502, then the next connection, then no candidate left, 10:02:48. A Disconnect-Request for
   NAS-Identifier `store-2`, which no connection had sent yet. `lab-edge` answered 502, the hub
   went on to `owgw-01`, that did not answer, and the hub answered 502 itself.

   ```
   hub  send_coa_to_client: forwarding Disconnect-Request (id 204 -> 2) to client lab-edge (10.74.0.60:34767): realm 4IRONWIFI:US: no connection matches NAS-Identifier "store-2", registration order, 2 candidates of 3 connections
   hub  forward_coa_response: Disconnect-NAK (id 2) from client lab-edge with Error-Cause 502
   hub  forward_coa_response: request id 204 tried on the next candidate after Error-Cause 502 from client lab-edge
   hub  handle_expired_reverse_coa: request id 204 from server fr-coa not answered, Error-Cause 502
   hub  send_reverse_coa_nak: sending Disconnect-NAK (id 204) with Error-Cause 502 to server fr-coa
   ```
6. A 503 is final, 10:04:28. After an Access-Request through `lab-edge` as `store-2` (10:04:11), the
   same Disconnect-Request went to `lab-edge` by NAS-Identifier. Its NAS answered 503, the hub relayed
   it and `owgw-01` never saw the request.

   ```
   hub  remember_identifier: client lab-edge, realm 4IRONWIFI:US: NAS-Identifier "store-2"
   hub  send_coa_to_client: forwarding Disconnect-Request (id 241 -> 3) to client lab-edge (10.74.0.60:34767): realm 4IRONWIFI:US: route by NAS-Identifier "store-2" 17 s ago, 1 of 3 connections match, 2 candidates
   hub  forward_coa_response: Disconnect-NAK (id 3) from client lab-edge with Error-Cause 503
   ```
7. Precedence, 10:04:32. An Access-Request through `lab-edge` as `openwifi.wlan.local` at 10:04:29
   put that NAS-Identifier on both connections, `lab-edge` the more recent. Only `owgw-01` had the
   Operator-NAS-Identifier. A CoA-Request with both went to `owgw-01`. CoA-ACK.

   ```
   hub  send_coa_to_client: forwarding CoA-Request (id 171 -> 3) to client owgw-01 (10.144.0.210:41352): realm 4IRONWIFI:US: route by Operator-NAS-Identifier 28 octets 70334d464d635279.. 24 s ago, 1 of 3 connections match, 2 candidates
   ```
8. The most recent first, 10:04:35 and 10:06:41. A CoA-Request with the NAS-Identifier alone went to
   `lab-edge`, which had sent it 3 s before. After the phone's Accounting-Request through `owgw-01` at
   10:06:08 the same request went to `owgw-01`.

   ```
   hub  send_coa_to_client: forwarding CoA-Request (id 222 -> 4) to client lab-edge (10.74.0.60:34767): realm 4IRONWIFI:US: route by NAS-Identifier "openwifi.wlan.local" 3 s ago, 2 of 3 connections match, 2 candidates
   hub  send_coa_to_client: forwarding CoA-Request (id 14 -> 5) to client owgw-01 (10.144.0.210:41352): realm 4IRONWIFI:US: route by NAS-Identifier "openwifi.wlan.local" 33 s ago, 2 of 3 connections match, 2 candidates
   ```
9. Unknown Operator-Name, 10:05:25. A Disconnect-Request with `Operator-Name 4NOSUCHOPERATOR:GB`, sent
   with radclient to the hub's own UDP listener, because the IDP does not send a request for a realm
   it has no connection for.

   ```
   hub  findcoaserver: no realm matches Operator-Name 4NOSUCHOPERATOR:GB
   hub  dispatch_reverse_coa: no route for Disconnect-Request (id 207) with Operator-Name realm 4NOSUCHOPERATOR:GB, Error-Cause 502
   ```

Findings of this run:

- The controller's proxy in this lab build answers nothing to a request without the
  Operator-NAS-Identifier it issued. Each such request cost the hub the full `reverseCoATimeout`
  (steps 3, 5 and 8). That is a gap of the lab build and not of this branch; a proxy that cannot
  place a request should answer 502.
- The connection from the controller's proxy logged `group x448`. Its TLS library is OpenSSL 3.0,
  which has no ML-KEM. The other connections at the hub logged `group X25519MLKEM768`.

## Run of 17 December 2026, release reverse-coa-poc-20261217, a catch-all client

All times UTC. The hub ran the Rocky Linux 9 binary of the release (commit a995ccd, sha256
1ba4bba5663c7868). The path is the one of 10 December, through the controller, with a phone on the
access point.

For this run the hub had one more client, `litbench-catchall`, with `ReverseCoAOperatorRealm /.*/`.
It was a small script on the hub. Once a second it sent an Access-Request with the Operator-Name,
the NAS-Identifier and the Operator-NAS-Identifier of `owgw-01`, and it answered every CoA-Request
with an ACK. The CoA-Requests came from the IDP and set the bandwidth of the phone.

1. The build from before the change, 15:41:46. The catch-all client got the CoA-Request and its ACK
   went back to the IDP. The access point logged nothing.

   ```
   hub  send_coa_to_client: forwarding CoA-Request (id 43 -> 0) to client litbench-catchall (127.0.0.1:37618): realm 4IRONWIFI:US: route by Operator-NAS-Identifier 28 octets 70334d464d635279.. 0 s ago, 2 of 3 connections match, 3 candidates
   hub  forward_coa_response: CoA-ACK (id 0) from client litbench-catchall answers request id 43 from server fr-coa
   ```
2. The release, the same request, 15:42:44. It went to `owgw-01` and the phone got the bandwidth.

   ```
   hub  send_coa_to_client: forwarding CoA-Request (id 137 -> 0) to client owgw-01 (10.144.0.210:42684): realm 4IRONWIFI:US: route by Operator-NAS-Identifier 28 octets 70334d464d635279.. 7 s ago, 1 of 3 connections match, 3 candidates
   AP   hostapd: phy6g-ap0: STA fe:44:9d:8a:46:36 RADIUS: CoA: bandwidth changed to 500000000/500000000 (up/down)
   hub  forward_coa_response: CoA-ACK (id 0) from client owgw-01 answers request id 137 from server fr-coa
   ```
3. The release, the NAS-Identifier alone, 15:42:45. It went to `owgw-01` first. The proxy of the
   controller answers 502 without its Operator-NAS-Identifier, `lab-edge` answered 502 too, and the
   catch-all client was tried last and answered with an ACK. So a catch-all client can still get a
   request that every client with a literal realm has refused. If that matters, give the realms of
   the catch-all block their own names too.
4. The release, `Operator-Name 4OTHER:GB`, 15:43:24. Only the catch-all client matches this realm,
   and it got the request.
5. The extra client removed, 15:44:05. The CoA-Request with the Operator-NAS-Identifier got an ACK
   from `owgw-01`. The one with the NAS-Identifier alone and a Disconnect-Request for an unknown
   NAS-Identifier got a 502 after both connections were tried.

## Earlier runs on this bench, 3 and 4 December

These ran on the build before the 7 December changes. That build had different log wording, used
Status-Server packets for learning, and used an unroutable address in a CoA for matching. At the
time the hub's `reverseCoATimeout` was 30 s and the access point ran a stock hostapd. Precedence,
the most recent first, the 503, the timeout and the 502 were run again on build 55c2f05 on
10 December, above. The NAS directly at the hub and the Proxy-State case were not.

- Precedence: the access point and the lab edge had both carried the NAS-Identifier, and only the
  access point the Operator-NAS-Identifier. A request carrying both went to the access point.
- Recency: both connections had carried the same NAS-Identifier. A request by NAS-Identifier went
  to the one that carried it last. After the phone authenticated again through the access point,
  the same request went to the access point.
- A 503 is final: the NAS behind the lab edge was a responder that answers 503 to every request.
  A request routed to the lab edge got the 503 back at the originator, and the access point never
  saw it.
- Timeout: with the access point's packets dropped at the hub, the request went to the access
  point first, had no answer for the 30 s timeout, went to the lab edge, which answered 502, and
  the originator got that NAK after 31 s.
- Loopback NAS-IP-Address: hostapd sends `NAS-IP-Address 127.0.0.1`, which is not recorded. A
  request carrying only that went through the candidates: the lab edge answered 502, then the
  access point's proxy matched the address of its hostapd client and delivered it. Build
  55c2f05 does not use that address for matching at all, so it would go the same way.
- A NAS directly at the hub: an OpenWrt hostapd with RADIUS over TLS and reverse CoA on its own
  connections, one for authentication and one for accounting, configured at the hub as a NAS
  block. A Disconnect by its Operator-NAS-Identifier went straight to it. By NAS-Identifier it went
  to the more recent of its two connections, and with the NAS silenced, to its other connection
  after `reverseCoATimeout`.
- Proxy-State: hostapd's DAS refuses Proxy-State (Error-Cause 401, "DAS: Unsupported attribute
  33"). The last hop strips it from what it hands the NAS and puts the originator's copy back on
  the answer, ACK or NAK, as RFC 5176 section 3.1 asks of a proxy.

## Findings

1. The IDP must key the connection on accounting as well as on authentication; see the IDP
   configuration above. The example site shipped in FreeRADIUS 3.2.11
   (`raddb/sites-available/reverse-coa`) sets the realm key and the `cui:` key in `post-auth` only
   and the `sid:` key on Accounting-Start only, so it has the same gap.
2. The originator has to wait for all the candidates the hub may try. FreeRADIUS 3.2.11 waits
   `mrd` seconds, 30 by default and at most 60, and does not send the request again over the
   stream. With `reverseCoATimeout 35` that covers one silent candidate, not two.
3. A NAS with one connection for authentication and one for accounting is two candidates. If it
   is silent, that costs two timeouts before the hub tries another connection.
4. A 503 is final. With two NASes using the same NAS-Identifier behind different connections, the
   request goes to the one seen last, and its 503 goes back to the originator. Give every NAS its
   own NAS-Identifier.
5. hostapd running next to its proxy reports a loopback NAS-IP-Address, so addresses are never
   used for matching there. The hub matches on the Operator-NAS-Identifier and the
   NAS-Identifier.
6. Take the Calling-Station-Id from the latest accounting record. Android's randomised address can
   change between associations; on 3 December it did on every association, on 7 December it did
   not.
7. Upgrading the OpenWrt package does not restart the proxy. After `apk add` the old process kept
   running until `/etc/init.d/radsecproxy restart`. The package built from this branch now restarts
   it after an upgrade.
8. On CentOS Stream 9 the system crypto policy decides whether OpenSSL offers ML-KEM. With
   `DEFAULT` the IDP agreed on X25519 with the hub; with `DEFAULT:PQ` on both, every hop agreed on
   X25519MLKEM768. OpenWrt's OpenSSL 3.5 offers it by default.
9. The access point's proxy, as the controller renders it, writes nothing to the system log: the
   rendered configuration sets no `LogLevel` or `LogDestination`, and the init script does not pass
   the process's output to the log.

## Not yet covered

- The limit of 4096 identifiers per connection, on the bench. Unit tests only.
- `ReverseCoAIdentifierRouting log` with real traffic, and the `DIFFERS` notice.
- The realm-name exclusion (a NAS-Identifier equal to a namespace 1 realm).
- Many connections for one realm under load. A unit measurement, 50 connections with 4096 values
  each, gives about 5 ms per request on one laptop core.
