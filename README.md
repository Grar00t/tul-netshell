# tul-netshell

Read-only network diagnostics, Linux kernel telemetry (`diagnose-view` + live `watch`), Netlink path/XDP inspection, non-blocking port scanning, offline ACL auditing, Cisco IOS-XE RESTCONF & NETCONF/YANG over SSH (port 830), Cisco ISE Open API/MnT, and MCP (`stdio` + Streamable HTTP) server in pure **C99** (~125 KB binary on Linux x86-64).

![C99](docs/badges/c99.svg)
![Linux x86-64](docs/badges/linux-x86-64.svg)
![eBPF/XDP](docs/badges/ebpf-xdp.svg)
![Cisco IOS-XE RESTCONF](docs/badges/cisco-ios-xe-restconf.svg)
![MCP 2025-11-25](docs/badges/mcp-2025-11-25.svg)
![Read-Only](docs/badges/read-only.svg)
![License](docs/badges/license.svg)

![tul-netshell showing a BGP FlowSpec config preview](docs/badges/terminal.svg)

- **Zero heavy runtimes:** No Python, no Node.js, no `popen()`, no child shell processes.
- **Direct kernel telemetry (`user-view` vs `diagnose-view`):** Reads `/proc/net/{dev,route,tcp,udp,arp,snmp,netstat,softnet_stat}`, `getifaddrs()`, `AF_NETLINK` (`RTM_GETROUTE`, `RTM_GETLINK` `IFLA_XDP` + `IFLA_STATS64`), and read-only `bpf()` program info.
- **Live terminal watch (`--watch`):** Non-blocking `poll()` loop over raw `termios` showing per-interface `RX/TX PPS`, `KB/s`, drops/errors, socket states, RTT, TCP retransmits, and softnet drops (`+`/`-`/`r`/`q`).
- **Non-blocking port & banner scanner:** Bounded concurrency using `SOCK_NONBLOCK`, `poll()`, and `SO_ERROR` with RTT measurement and FIPS 180-4 SHA-256 receipts.
- **NETCONF/YANG over SSH (port 830):** Read-only RFC 6241/6242 (`1.0` EOM and `1.1` chunked framing) via `libssh2` with SSH hostkey SHA-256 pinning / `known_hosts` verification (`capabilities`, `get`, `get-config` on `<running/>` only).
- **Offline ACL & Mitigation Auditor:** Detects shadowed rules, broad `0.0.0.0/0` permits, and simulates 5-tuple First-Match verdicts; generates S-RTBH (RFC 5635) and BGP FlowSpec (RFC 8955) config previews without pushing to devices.
- **MCP server (`--mcp` / `--mcp-http`):** Line-delimited JSON-RPC 2.0 (`protocolVersion: "2025-11-25"`) over `stdio` OR loopback **Streamable HTTP (`http://127.0.0.1:9000/mcp` and `/mcp/`)** for Cisco DevNet Web MCP Inspector, Claude Code, and local LLMs — exposing 19 strictly read-only tools (including `tul_cisco_cloud` for Catalyst Center/Meraki, `tul_cisco_support`, `tul_cisco_cli_show`, `tul_cisco_fmc`, `tul_netconf`, `tul_cisco_restconf`, `tul_cisco_ise` with mTLS + MnT circuit breaker, `tul_tls_inspect`, and `tul_audit`) with optional constant-time `TUL_MCP_TOKEN` auth gating (zero Python, zero venv, zero FastMCP).

[Build](#build) · [Terminal UI](#terminal-ui) · [Commands](#commands) · [Cisco IOS-XE](#cisco-ios-xe) · [MCP server](#mcp-server) · [XDP filter](#xdp-filter) · [Source layout](#source-layout) · [Limits](#limits)

## Build

Requires a C99 compiler, `libcurl` (`libcurl4-openssl-dev`), and `libssh2` (`libssh2-1-dev`) development headers (`clang` and `libbpf-dev` optional for XDP).

```bash
git clone https://github.com/Grar00t/tul-netshell
cd tul-netshell
make        # build/tul-netshell
make test   # unit tests
make san    # unit tests under ASan and UBSan
make xdp    # build/tul_xdp_drop.o
```

## Terminal UI

```bash
./build/tul-netshell                   # interactive TUI (<tul> / <tul-diag>)
./build/tul-netshell --watch 1000 1.1.1.1  # live watch loop (+/- interval, r refresh, q quit)
```

| Key | Action |
|---|---|
| `1`–`6` (`1`–`4` in diag) | Open a tab |
| `Tab` | Next tab |
| `d` | Toggle `user-view` (`<tul>`) / `diagnose-view` (`<tul-diag>`) |
| `w` | Enter live `watch` mode |
| `q` / `Ctrl+C` | Quit |

## Commands

Run one command and exit with `--cmd`. Add `--diagnose` for `diagnose-view` telemetry commands and `--json` for JSON output.

| Command | Result |
|---|---|
| `summary` | Host, OS, user, primary interface, default gateway |
| `ifaces`, `sockets`, `routes`, `arp` | Live Linux kernel tables (`ifaces` includes `rx/tx_errors` and `rx/tx_dropped`) |
| `diag-snmp` (`--diagnose`) | `/proc/net/snmp` IP/ICMP/TCP/UDP counters & error/retransmit stats |
| `diag-netstat` (`--diagnose`) | `/proc/net/netstat` `TcpExt`/`IpExt` counters (SYN cookies, listen drops, timeouts, csum errors) |
| `diag-softnet` (`--diagnose`) | `/proc/net/softnet_stat` per-CPU processed/dropped/time_squeeze counters |
| `diag-xdp [iface]` (`--diagnose`) | Netlink `RTM_GETLINK` `IFLA_XDP` mode/prog_id, `IFLA_STATS64` drops/errors, `bpf()` prog info |
| `scan <ip> <ports> [timeout_ms]` | Non-blocking TCP scan (e.g. `22,53,80,443`) + banner + SHA-256 |
| `audit <host/ip> [ports] [tmo]` | One-shot terminal/JSON audit: DNS + Netlink path/RPF + TCP scan + TLS cert + SHA-256 |
| `tls <host> [port]` | Live TLS/X.509 certificate inspection (Subject, Issuer, expiry, SHA-256) |
| `ise <op> [arg]` | Read-only Cisco ISE Open API & MnT query (`deployment-nodes`, `active-count`, `session-by-mac/ip/user`) |
| `netconf <op> [filter]` | Read-only NETCONF/YANG over SSH port 830 (`capabilities`, `get`, `get-config`) |
| `cli-show <show cmd>` | Read-only Cisco IOS/IOS-XE SSH `show` (port 22, strict 7-command allowlist + secret redaction) |
| `fmc <op> [policy_uuid]` | Read-only Cisco Secure FMC REST v1 query (`server-version`, `domains`, `devices`, `access-policies`, `access-rules`, `network-objects`, `intrusion-policies`, `health-alerts`) |
| `support <op> <arg>` | Read-only Cisco Support APIs via OAuth2 (`psirt-iosxe`, `psirt-nxos`, `psirt-cve`, `eox-pid`, `eox-sn`, `bug-id`, `bug-iosxe`) |
| `cloud <op> [id]` | Read-only Catalyst Center (`dnac-devices`, `dnac-health`, `dnac-site-health`, `dnac-client-health`, `dnac-issues`) & Meraki (`meraki-orgs`, `meraki-networks`, `meraki-org-devices`, `meraki-org-statuses`, `meraki-net-devices`, `meraki-net-clients`) |
| `path <ip>` | Netlink/`/proc` route lookup + RPF sanity check |
| `acl-check <src> <dst> <proto> <port> <rules>` | Offline First-Match 5-tuple dry-run & shadow audit |
| `nat [host] [ext]` | SSDP/UPnP gateway discovery, double-NAT & CGNAT check |
| `dns <hostname>` | DNS A lookup with latency |
| `port <host> <port>` | Single TCP connect test with latency |
| `cidr <ip/prefix>` | Netmask, Cisco wildcard, usable range, RFC scope |
| `mac <addr>` | Validate an IEEE or Cisco MAC address |
| `ja4 <fingerprint>` | Decode a JA4 TLS fingerprint |
| `b64 <text>` | Base64 encode |
| `rtbh <ip/prefix> [community]` | IOS-XE S-RTBH preview (RFC 5635) |
| `flowspec <cidr> [proto] [port]` | IOS-XE BGP FlowSpec preview (RFC 8955) |
| `cisco <resource>` | Read-only IOS-XE RESTCONF `GET` query (RFC 8040) |

`nat ext`, and `r` on the NAT tab, contact `api.ipify.org` to find your public IP. Plain `nat` does not.

## Cisco IOS-XE

```bash
export TUL_CISCO_HOST="<host>"
export TUL_CISCO_USER="<username>"
export TUL_CISCO_PASS="<password>"

./build/tul-netshell --cmd "cisco interfaces-oper"
./build/tul-netshell --cmd "cisco static-routes"
```

Resources: `interfaces`, `interfaces-oper`, `routes`, `static-routes`, `static-route`, `hostname`.

Set `TUL_CISCO_PORT` to use another port. TLS certificates are verified by default. For a lab device with a self-signed certificate, set `TUL_CISCO_INSECURE=1`.

### NETCONF/YANG over SSH (port 830, RFC 6241/6242)

```bash
export TUL_NETCONF_HOST="127.0.0.1"
export TUL_NETCONF_PORT=830
export TUL_NETCONF_USER="root"
export TUL_NETCONF_PASS="<password>"
# Pin hostkey SHA-256 (or set TUL_NETCONF_KNOWN_HOSTS=<path> / TUL_NETCONF_INSECURE_HOSTKEY=1 for lab):
export TUL_NETCONF_HOSTKEY_SHA256="<64-hex-sha256>"

./build/tul-netshell --cmd "netconf capabilities"
./build/tul-netshell --cmd "netconf get interfaces"
./build/tul-netshell --cmd "netconf get-config interfaces"
```

Strictly read-only (`capabilities`, `get`, `get-config` on `<running/>`); `<edit-config>`, `<copy-config>`, `<delete-config>`, and `<commit>` are rejected.

## MCP server

`--mcp` speaks line-delimited JSON-RPC 2.0 (`protocolVersion: "2025-11-25"`) on `stdin` and `stdout` and works with Cisco MCP Inspector and local LLM clients.

| Tool | Returns |
|---|---|
| `tul_interfaces` | Linux interfaces with RX/TX counters |
| `tul_routes` | IPv4 routes and default gateway |
| `tul_sockets` | Active TCP and UDP sockets |
| `tul_arp` | ARP neighbor table |
| `tul_nat_probe` | UPnP SSDP, double-NAT, and CGNAT report with SHA-256 receipt |
| `tul_cisco_restconf` | GET-only Cisco IOS-XE RESTCONF query (RFC 8040) |
| `tul_net_calc` | CIDR, JA4, S-RTBH, and BGP FlowSpec previews |
| `tul_port_scan` | Bounded non-blocking TCP port & banner scan with SHA-256 receipt |
| `tul_path_diagnose` | Netlink route lookup + RPF check + optional IOS-XE RESTCONF state |
| `tul_acl_audit` | Offline First-Match ACL simulation and shadowed/broad rule detector |
| `tul_dns_lookup` | Native C99 DNS A lookup (`getaddrinfo`, zero subprocess) with RTT |
| `tul_tls_inspect` | Live read-only TLS/X.509 certificate inspector (Subject, Issuer, NotBefore/NotAfter, chain, SHA-256) |
| `tul_cisco_ise` | Read-only Cisco ISE Open API & MnT queries (`deployment-nodes`, `certificates`, `policy-sets`, `active-count`, `active-list`, `session-by-mac/ip/user`) with per-user `X-ISE-Authorization`, mTLS (`ISE_CLIENT_CERT`/`ISE_CLIENT_KEY`), `ISE_CA_BUNDLE`, and MnT rate-gate/circuit breaker |
| `tul_audit` | One-shot terminal/JSON audit combining DNS + Netlink path/RPF + TCP scan + live TLS cert + unified SHA-256 receipt |
| `tul_netconf` | Read-only NETCONF/YANG over SSH (port 830, RFC 6242 1.0/1.1) via `libssh2` (`capabilities`, `get`, `get-config`) |
| `tul_cisco_cli_show` | Read-only Cisco IOS/IOS-XE SSH `show` over port 22 (7-command allowlist, hostkey SHA-256 pinning, secret redaction) |
| `tul_cisco_fmc` | Read-only Cisco Secure FMC REST v1 queries (`server-version`, `domains`, `devices`, `access-policies`, `access-rules`, `network-objects`, `intrusion-policies`, `health-alerts`) |
| `tul_cisco_support` | Read-only Cisco Support APIs via OAuth2 `client_credentials` (`psirt-iosxe`, `psirt-nxos`, `psirt-cve`, `eox-pid`, `eox-sn`, `bug-id`, `bug-iosxe`) |
| `tul_cisco_cloud` | Read-only Cisco Catalyst Center (DNAC) and Meraki Dashboard HTTPS GET queries (`dnac-*`, `meraki-*`) |

**Stdio transport:**

```bash
printf '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}\n' | ./build/tul-netshell --mcp
```

**Streamable HTTP transport (for Cisco DevNet Web MCP Inspector — zero Python):**

```bash
./build/tul-netshell --mcp-http 9000
# Endpoint: http://127.0.0.1:9000/mcp (Transport Type: Streamable HTTP)
# Health:   curl -i http://127.0.0.1:9000/
# Probe:    curl -i http://127.0.0.1:9000/mcp   (406 confirms endpoint is up)
```

Set `TUL_MCP_TOKEN` to require constant-time auth via `params.auth_token` (`stdio`) or `Authorization: Bearer <secret>` (`--mcp-http`):

```bash
TUL_MCP_TOKEN="<secret>" ./build/tul-netshell --mcp-http 9000
```

## XDP filter

`ebpf/tul_xdp_drop.c` drops IPv4 prefixes using an LPM trie. It counts passed and dropped packets per CPU and handles up to two VLAN tags. Building it needs `clang` and `libbpf-dev`.

```bash
make xdp    # build/tul_xdp_drop.o
ip link set dev <iface> xdp obj build/tul_xdp_drop.o sec xdp
```

Attaching needs `CAP_BPF` and `CAP_NET_ADMIN`. **Once attached, it can drop live traffic on that interface.**

## Source layout

| Path | Contents |
|---|---|
| `src/main.c` | Entry point and CLI options |
| `src/tui.c`, `src/term_raw.c` | Terminal UI, `user-view`/`diagnose-view` gate, raw `termios`, non-blocking `poll()` watch loop |
| `src/os_bridge.c` | `/proc/net/{dev,route,tcp,udp,arp,snmp,netstat,softnet_stat}`, `getifaddrs()`, `AF_NETLINK` (`RTM_GETROUTE`, `RTM_GETLINK` `IFLA_XDP`), `bpf()` |
| `src/net_probe.c` | SSDP, UPnP, NAT, DNS, non-blocking TCP scanner & banner grabber, live TLS/X.509 inspector |
| `src/cisco_restconf.c` | Read-only IOS-XE RESTCONF client (RFC 8040) |
| `src/cisco_ise.c` | Read-only Cisco ISE Open API/MnT client (mTLS, per-user auth, MnT circuit breaker) |
| `src/cisco_cli_ssh.c` | Read-only Cisco SSH `show` allowlist client (port 22 via `libssh2`, secret redaction) |
| `src/cisco_fmc.c` | Read-only Cisco Secure FMC REST v1 client (HTTPS-only, `access-rules`, `FMC_CA_BUNDLE`, token wipe) |
| `src/cisco_support.c` | Read-only Cisco Support APIs client (PSIRT / EoX / Bug Search, OAuth2 `client_credentials`, strict HTTPS) |
| `src/cisco_cloud.c` | Read-only Catalyst Center (DNAC) and Meraki Dashboard HTTPS GET client (`X-Auth-Token` / `X-Cisco-Meraki-API-Key`, secret wipe) |
| `src/netconf_ssh.c` | Read-only NETCONF/YANG over SSH client (port 830, RFC 6241/6242 via `libssh2`) |
| `src/tul_util.c` | CIDR, MAC, JA4, Base64, SHA-256, ACL auditor, RTBH/FlowSpec previews |
| `src/mcp_server.c` | MCP JSON-RPC 2.0 `stdio` & Streamable HTTP (`/mcp`, `/mcp/`) server + `TUL_MCP_TOKEN` auth gate |
| `ebpf/tul_xdp_drop.c` | eBPF/XDP LPM-trie prefix drop filter |
| `tests/` | Unit & sanitizer tests |

## Applied Use Cases

- **Read-only AI / MCP network triage:** Connect Cisco MCP Inspector, Claude Code, or a local LLM via `--mcp` (`stdio`) or `--mcp-http 9000` (Streamable HTTP) to correlate Linux Netlink routes/RPF, live TCP port/TLS cert checks, and Cisco IOS-XE / ISE telemetry without exposing write permissions or shell access.
- **Cisco IOS-XE & ISE operational diagnostics:** Query IOS-XE interfaces/routes over RESTCONF (RFC 8040) or NETCONF/YANG over SSH (port 830, RFC 6241/6242), and inspect Cisco ISE deployment nodes, certificates, policy sets, and per-identifier MnT sessions with mTLS and MnT rate-gating.
- **DDoS & ACL pre-change verification:** Audit 5-tuple ACL rulesets offline for shadowed or overly broad `0.0.0.0/0` permits and generate RFC 5635 S-RTBH / RFC 8955 BGP FlowSpec previews paired with an optional Linux eBPF/XDP LPM-trie drop filter.
- **Linux kernel drop & congestion hunting:** Enter `diagnose-view` (`--diagnose`) to inspect `/proc/net/{snmp,netstat,softnet_stat}` and Netlink `IFLA_XDP` drop counters, or run `--watch` for live per-interface PPS, RTT, and TCP retransmit deltas.

## Limits

- Sends no `POST`, `PUT`, `PATCH`, or `DELETE` to IOS-XE or ISE devices, and rejects NETCONF `<edit-config>`/`<delete-config>`/`<copy-config>`/`<commit>` RPCs.
- Tested on Linux x86-64 only. Windows is not supported yet.
- Do not use it with production credentials outside your own lab. See [`SECURITY.md`](SECURITY.md).

## Disclaimer

This is an independent open-source community project and is not an official Cisco Systems product, nor is it endorsed or supported by Cisco. Cisco, IOS XE, ISE, and DevNet are trademarks of Cisco Systems, Inc.

## License

MIT, see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE). `ebpf/tul_xdp_drop.c` is Dual BSD/GPL.
