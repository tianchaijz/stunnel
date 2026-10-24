# Client destination routing

HTTP CONNECT, ordinary HTTP requests, SOCKS5 TCP and numeric SOCKS5 UDP destinations use the client's routing policy. Local destinations connect from the client machine, including while normal or reverse QUIC peers are unavailable. Server and relay forwarding keep their existing behavior.

```toml
[routing]
bypass_local = true # default, including when [routing] is absent

[[routing.rules]]
cidr = "10.20.0.0/16"
action = "tunnel" # reach this private network from the remote endpoint

[[routing.rules]]
domain = "*.office.example"
action = "direct" # resolve and connect on the client

[[routing.rules]]
domain = "exact.example"
action = "tunnel"
```

The first matching rule wins. Rules precede the local preset. Unmatched destinations use the tunnel. Disabling `bypass_local` disables only the preset, so explicit rules still apply. A direct TCP connection failure is reported to the proxy client. Direct UDP failures drop datagrams. Neither falls back to the tunnel.

Each rule requires exactly one `cidr` or `domain` and an action of `direct` or `tunnel`. Unknown fields and invalid rules fail configuration loading. CIDRs must have no host bits. Domains use ASCII hostname labels, match without case sensitivity, and allow one terminal dot. Use A-labels for international names. An exact pattern matches only that name. `*.example.com` matches complete-label descendants, including `a.b.example.com`, and excludes `example.com`. Other wildcard forms are rejected.

CIDR rules match literal IP targets only. Domain rules match the original hostname without resolving it. A numeric dotted hostname such as `127.0.0.1.` remains a hostname and uses the tunnel by default. Tunnel-selected names retain their original authority and are resolved at the remote endpoint. Only direct-selected names resolve on the client, with no second policy pass over the resulting addresses. A direct `localhost` target uses client loopback addresses deterministically. Other direct names retain their original spelling and terminal dot during DNS lookup.

The preset includes `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `::1/128`, `fc00::/7`, `fe80::/10`, and exact `localhost` with optional terminal dot. It excludes CGNAT, unspecified, multicast and documentation ranges. It does not classify `.local`, single-label hosts or subdomains of `localhost` as local. IPv4-mapped IPv6 targets normalize to IPv4 for matching and direct sockets. Mapped CIDRs with prefix `/96` or longer normalize to IPv4 CIDRs; wider mapped ranges are rejected. Native IPv6 rules such as `::/0` do not match normalized mapped IPv4.

Direct TCP setup has the existing ten-second setup budget, including DNS. IPv6 authorities require brackets. IPv6 link-local destinations are unsupported because they need an interface scope that SOCKS5 cannot carry and scoped HTTP authorities are rejected.

SOCKS5 UDP routes each numeric destination independently. An association can mix direct and tunnel packets. It opens its tunnel lazily, so pending or failed tunnel setup does not prevent local traffic. After a tunnel failure, the association drops queued and partial remote packets and discards new remote packets for one second. The first new remote packet after that cooldown opens a fresh tunnel. Failed packets are never replayed. There is no timer-driven reconnect, so receive-only flows need a new client packet or a new association to recover. Queues are bounded to 32 packets each and drop excess packets. Direct replies are accepted only from endpoints successfully sent a packet within the last 60 seconds, up to 128 endpoints per address family. Replies do not extend that authorization. This address allowlist does not authenticate senders. Reply payloads above 1478 bytes are dropped to fit the dependency's reserved SOCKS header.

The client-facing SOCKS UDP socket supports IPv4 clients only, even when forwarding to IPv6 destinations. The existing SOCKS dependency silently discards UDP hostname packets and exposes no incoming client endpoint after the first datagram. This feature preserves those limitations. It does not add UDP hostname routing or client source pinning. The TCP holder's lifetime still controls its UDP association.

A proxy listener bound outside loopback exposes client-local services to anyone who can reach that listener. The SOCKS proxy has no authentication.
