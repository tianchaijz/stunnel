# Forward routing and failover

Clients accept an ordered `[[servers]]` list. Relays accept an ordered `[[upstreams]]` list. The legacy flat client fields and relay `[upstream]` table remain single-peer configurations. A server with neither upstream form forwards directly.

Each peer requires `server_addr`, `server_name`, `server_cert`, `private_key`, and `tunnel_type`. Supported transports are `tlstcp`, `anytls`, `quic`, and `s2n-quic`. An AnyTLS peer also requires its own nonempty password. Credentials and transport options do not inherit from another peer. Empty lists, mixed legacy and list forms, incomplete peers, and unknown peer fields are rejected. Every peer's configuration and credentials are loaded before traffic is accepted, including backups. Relay self-loop checks apply to every peer.

Examples are [client-failover.toml](../config/client-failover.toml) and [relay-failover.toml](../config/relay-failover.toml). These examples use a different transport and certificate for each peer.

## Weighted round-robin

Set top-level `route_strategy = "weighted_round_robin"` to distribute new TCP flows and UDP associations across peers. Omitted policy or `route_strategy = "failover"` preserves ordered failover. Set `weight = 3` within each peer entry to request three times the share of a peer with `weight = 1`. Weights default to one and must be integers from 1 through 4294967295, even in failover mode. The policy works with legacy flat client fields, `[[servers]]`, `[upstream]`, and `[[upstreams]]`. A direct server or singleton route behaves as before.

The shared smooth weighted scheduler selects one primary per setup. Counts describe claimed attempts, including cancelled or failed attempts, rather than bytes, packets, successful connections, or underlying QUIC carriers. Stable healthy peers receive their configured proportions over complete weighted cycles. Equal scores favor configuration order. A due cooldown probe takes priority, with the oldest deadline first. Ready membership changes reset scores, so failures and recovery interrupt strict ratios.

After a failed primary, fallback scans configuration order once, excluding that primary. Fallback does not change scheduler scores or multiply attempts by weight. An unavailable peer is checked when the scan reaches it and is never revisited in that setup. Established flows keep their selected peer.

Manual configuration examples are [client-weighted.toml](../config/client-weighted.toml) and [relay-weighted.toml](../config/relay-weighted.toml). The configuration generator retains its existing interface.

## Setup and established traffic

Under the default failover policy, each new TCP or UDP flow tries eligible peers once in configured order. An attempt includes opening the transport, sending the STunnel request, and receiving a valid bind reply. Failed setup can try the next peer, including failures that arrive after AnyTLS stream creation. The relay preserves the exit's original valid bind reply bytes.

Application data stays local until a valid bind reply arrives. Setup retries may open destination TCP connections through multiple peers, but they do not replay application data. After a valid bind reply, downstream success delivery and data transfer cannot trigger another attempt. Established flows remain on the selected peer. Recovering a primary does not move or interrupt existing backup flows.

## Deadlines and recovery

Client forward setup has a ten-second total deadline, including legacy single-server configurations. Relays use their original ten-second admission deadline across the inbound header, all attempts, and downstream bind delivery. A relay holds one of its 64 shared flow permits through setup and data transfer. The client route has no corresponding 64-flow limit.

With multiple peers, an attempt receives the smaller of five seconds or the remaining time divided by the number of eligible untried peers. The last eligible attempt also remains capped at five seconds. Early failures leave more time for later attempts. A single peer receives the full remaining deadline and never enters cooldown, so subsequent flows can reconnect immediately.

For a multi-peer route, a proven remote transport-open failure puts that peer into a 30-second cooldown. New flows skip it. After cooldown expires, one new flow probes the peer while concurrent flows skip that probe. Successful setup or an inconclusive failure ends the probe. A cancelled probe lets another flow probe. Another proven remote failure starts a new cooldown. No background probes run. If every peer is cooling or already being probed, new flows fail immediately. Recovery can therefore take up to 30 seconds after a peer becomes reachable, followed by the next flow's setup time.

TLS certificate verification failures, capacity limits, opaque connector errors, cache-lock waits, and outer attempt timeouts do not prove a peer is down. Failures after transport opening, including destination refusal, malformed bind replies, and deferred AnyTLS authentication errors, also leave peer health unchanged. They still allow this flow to try the next peer. A wrong AnyTLS password can therefore consume an attempt on every flow.

## Reverse proxy compatibility

Multiple client peers cannot be combined with a nonempty `reverse_proxy`. Legacy singleton and single-entry list QUIC clients retain connection-owned reverse forwarding. AnyTLS reverse forwarding remains unsupported. TLS/TCP retains its existing behavior of ignoring reverse-proxy and QUIC transport settings. Relay mode rejects reverse control requests.

## Verify failover

On Linux with user/network namespaces and iproute2 available, run from the repository root:

```sh
cargo build --bins
STUNNEL_BIN_DIR="$PWD/target/debug" python3 scripts/verify_failover.py --exhaustive
```

The script checks client and relay selection with separate peer credentials and destination markers. It covers TCP and UDP, ordered and weighted selection across all transports, failed setup, cooldown recovery, and established flows without replay. The exhaustive run includes two real 30-second cooldown waits. Run [the relay verification](relay.md#verify-the-route) separately to check the restricted-network topology and legacy reverse forwarding.
