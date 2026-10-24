# Generate deployment configs and certificates

Use Python 3.10 or later and the repository's Rust `certgen` binary. The generator uses only the Python standard library.

```sh
cargo build --release --bins
python3 scripts/generate_configs.py
```

This creates `deployment/` in the current working directory. It contains `server-1/`, `server-2/`, `relay-1/`, `relay-2/`, and `client/`, each with `config.toml` and the credentials it needs. The client lists both relays in order. Each relay lists both servers in order. The default transport is AnyTLS. Use `--transport tlstcp`, `--transport quic` (Quinn), or `--transport s2n-quic` to select another transport for every hop.

The default relay addresses are `198.51.100.20:4443` and `198.51.100.21:4443`. The default server addresses are `203.0.113.10:4443` and `203.0.113.11:4443`. These are documentation placeholders for separate hosts. For a same-host setup, use distinct relay and server ports. Before deployment, edit `servers[].server_addr` in `client/config.toml` and `upstreams[].server_addr` in every `relay-N/config.toml` to your hosts. Keep `server_name = "stunnel"`: it matches the fixed certificate SAN.

Use `--no-relay` to generate direct client-to-server bundles. Explicit `--server` and `--relay` lists replace their defaults independently. Repeat either flag for ordered backups. `--relay` cannot be combined with `--no-relay`. Bundles are always numbered, including a single `relay-1/` or `server-1/`.

```sh
python3 scripts/generate_configs.py \
  --relay 198.51.100.20:4443 \
  --relay 198.51.100.21:4443 \
  --server 203.0.113.10:4443 \
  --server '[2001:db8::10]:8443' \
  --transport quic --output deployment-relay
```

The client tries `relay-1`, then `relay-2`. Each relay tries `server-1`, then `server-2`. Relays are alternatives. Each flow uses one relay followed by one server. With `--no-relay` the client tries the servers directly. Failover applies to new flows; existing flows stay on their selected peers. These documentation addresses must be replaced with your hosts' addresses.

`--server` and `--relay` require numeric IP addresses with ports from 1 to 65535. Bracket IPv6 addresses. Wildcard and multicast advertised addresses, IPv6 zone identifiers, duplicate endpoints, and obvious relay self-loops are rejected. Private and loopback addresses are allowed. Each server binds the wildcard address for its advertised address family and port. Configure your firewall and host networking to make that address reachable. Servers start both TCP and UDP listeners, including when the selected outbound transport uses only one of them. AnyTLS and TLS-over-TCP bundles omit the optional `[quic]` table; the server still starts its default UDP QUIC listener. QUIC bundles explicitly select the matching `quic` or `s2n-quic` backend.

The client defaults to SOCKS5 at `127.0.0.1:1080` and HTTP at `127.0.0.1:1090`. Override them with `--socks5-listen IP:PORT` and `--http-listen IP:PORT`. Conflicting listeners are rejected. Binding a proxy to a non-loopback address exposes it to other hosts that can reach that address. No telemetry destination is generated.

The generator looks for `target/release/certgen`, then `target/debug/certgen`, relative to the repository. Use `--certgen /path/to/certgen` or `--certgen executable-on-PATH` to override it. It invokes certgen once for the server group and once for the relay group, each with a 30-second timeout. Direct mode generates only the server group. All peers use TLS name `stunnel`, matching certgen's fixed certificate SAN. The actual connection destination remains the numeric advertised address.

To generate three relays or three servers, repeat the corresponding flag for all three addresses. An explicit list replaces the defaults rather than extending them.

```sh
python3 scripts/generate_configs.py \
  --relay 198.51.100.20:4443 \
  --relay 198.51.100.21:4443 \
  --relay 198.51.100.22:4443 \
  --server 203.0.113.10:4443 \
  --server 203.0.113.11:4443 \
  --server 203.0.113.12:4443 \
  --output deployment-three
```

For a manual addition, copy an existing bundle from the same role group and update its listen address. Reuse that group's certificate, private key, and AnyTLS password. To add `relay-3`, copy a relay bundle with both groups' credentials and add the relay address to the client peer list. To add `server-3`, copy a server bundle and add the server address to every relay peer list, or to the client peer list in direct mode. No new credentials are needed within an existing group. Regenerating creates fresh credentials for each group and rotates every listener in that group. Distribute all regenerated bundles together.

## Deploy the bundles

Copy each complete role directory to its host. Put the existing STunnel binaries on PATH and start the servers, then all relays if present, then the client. The generated `README.md` contains the commands for every role. For example, from the directory containing the copied `server-1/` bundle:

```sh
cd server-1
stunnel_server --config config.toml
```

On the client host, from the directory containing its copied bundle:

```sh
cd client
stunnel_client --config config.toml
```

Run from inside each bundle because credential paths resolve against the process working directory. Entire bundles can move to a different filesystem path without editing their configs.

All relays share `relay-cert.pem`, `relay-key.pem`, and one AnyTLS password. All servers share a separate `server-cert.pem`, `server-key.pem`, and AnyTLS password. Other transports share the same group certificates and keys but omit passwords. Current STunnel mutual TLS requires the receiving group's certificate **and private key** on both ends of a hop. The client holds only relay credentials, or only server credentials in direct mode. Each relay holds both groups' credentials. Each server holds only server credentials. AnyTLS peer entries use the receiving group's password. Treat every bundle as secret material and transfer it securely. The generator does not print credentials. On Unix it creates directories with mode `0700` and files with mode `0600`.

## Output safety

`--output` defaults to `./deployment` in the current working directory. It must name a fresh directory under an existing parent. Existing directories, files, and symlinks, including dangling symlinks, are refused. There is no overwrite option. Generate a separate deployment when rotating credentials and distribute matching bundles together.

Generation finishes in a private temporary sibling directory before the generator exclusively creates the destination. Ordinary failures remove temporary files and any destination created by that invocation. Publication is not atomic. An interruption or process termination can leave partial output; a rerun refuses it. Inspect and remove an incomplete deployment yourself before reusing that path. Existing output created by another process is preserved.

Run the focused checks with a built certgen:

```sh
python3 scripts/test_generate_configs.py
```

Set `STUNNEL_CERTGEN=/path/to/certgen` to use another built binary for the tests. Checks requiring real certificate generation are skipped if no binary is available.

Generated clients include `[routing] bypass_local = true`. Local destinations connect from the client. Ordered domain/CIDR exceptions are described in [client routing](routing.md). Server and relay bundles do not use this policy.
