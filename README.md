# tul-netshell

Read-only network diagnostics for Linux, in C99. One ∼87 KB binary: terminal UI, one-shot CLI, and MCP `stdio` server.

![C99](docs/badges/c99.svg)
![Linux x86-64](docs/badges/linux-x86-64.svg)
![eBPF/XDP](docs/badges/ebpf-xdp.svg)
![Cisco IOS-XE RESTCONF](docs/badges/cisco-ios-xe-restconf.svg)
![MCP 2025-11-25](docs/badges/mcp-2025-11-25.svg)
![Read-Only](docs/badges/read-only.svg)
![License](docs/badges/license.svg)

![tul-netshell showing a BGP FlowSpec config preview](docs/badges/terminal.svg)

- Reads interfaces, routes, sockets, and ARP from `/proc` and `getifaddrs()`. It never spawns a shell.
- Finds UPnP gateways and detects double NAT and CGNAT.
- Queries Cisco IOS-XE over RESTCONF with `GET` only.
- Generates RTBH and FlowSpec config previews without sending them to a device.
- Includes an optional XDP filter that drops IPv4 prefixes in the kernel.

[Build](#build) · [Terminal UI](#terminal-ui) · [Commands](#commands) · [Cisco IOS-XE](#cisco-ios-xe) · [MCP server](#mcp-server) · [XDP filter](#xdp-filter) · [Source layout](#source-layout) · [Limits](#limits)

## Build

You need a C99 compiler and `libcurl` development headers.

```bash
git clone https://github.com/Grar00t/tul-netshell
cd tul-netshell
make        # build/tul-netshell
make test   # unit tests
make san    # tests under ASan and UBSan
```

## Terminal UI

```bash
./build/tul-netshell
```

| Key | Action |
|---|---|
| `1`–`8` | Open a tab |
| `Tab` | Next tab |
| `PgUp` / `PgDn` | Scroll |
| `Up` / `Down` | Command history |
| `r` | Refresh |
| `Ctrl+C` | Quit |

Number keys and `r` work only while the prompt is empty.

## Commands

Run one command and exit with `--cmd`. Add `--json` for JSON output.

| Command | Result |
|---|---|
| `summary` | Host, OS, user, primary interface, gateway |
| `ifaces`, `sockets`, `routes`, `arp` | Live kernel tables |
| `nat [host] [ext]` | UPnP gateway and double-NAT check |
| `dns <hostname>` | DNS A lookup with latency |
| `port <host> <port>` | TCP connect test with latency |
| `cidr <ip/prefix>` | Netmask, Cisco wildcard, host range |
| `mac <addr>` | Validate an IEEE or Cisco MAC address |
| `ja4 <fingerprint>` | Decode a JA4 TLS fingerprint |
| `b64 <text>` | Base64 encode |
| `rtbh <ip/prefix> [community]` | IOS-XE S-RTBH preview (RFC 5635) |
| `flowspec <cidr> [proto] [port]` | IOS-XE BGP FlowSpec preview (RFC 8955) |
| `cisco <resource>` | RESTCONF query, see [Cisco IOS-XE](#cisco-ios-xe) |

```console
$ ./build/tul-netshell --cmd "cidr 192.168.0.139/24"
CIDR:          192.168.0.139/24
Network:       192.168.0.0/24
Subnet Mask:   255.255.255.0
Cisco Wildcard:0.0.0.255
Broadcast:     192.168.0.255
Usable Range:  192.168.0.1 - 192.168.0.254 (254 hosts)
Scope:         RFC1918_PRIVATE
```

```console
$ ./build/tul-netshell --cmd "ja4 t13d1516h2_8daaf6152771_e5627efa2ab1"
JA4:        t13d1516h2_8daaf6152771_e5627efa2ab1 [VALID]
Transport:  TCP
Version:    TLS 1.3
SNI Mode:   Domain (d)
Ciphers:    15 | Extensions: 16 | ALPN: h2
Hash B:     8daaf6152771
Hash C:     e5627efa2ab1
```

```console
$ ./build/tul-netshell --cmd "summary; id"
[BLOCKED] shell metacharacters are forbidden in read-only mode
```

`nat ext`, and `r` on the NAT tab, contact `api.ipify.org` to find your public IP. Plain `nat` does not.

## Cisco IOS-XE

```bash
export TUL_CISCO_HOST="<host>"
export TUL_CISCO_USER="<username>"
export TUL_CISCO_PASS="<password>"

./build/tul-netshell --cmd "cisco interfaces-oper"
./build/tul-netshell --cmd "cisco static-routes"
./build/tul-netshell --cmd "cisco static-route 203.0.113.0/24"
```

Resources: `interfaces`, `interfaces-oper`, `routes`, `static-routes`, `static-route`, `hostname`.

Set `TUL_CISCO_PORT` to use another port. TLS certificates are verified by default. For a lab device with a self-signed certificate, set `TUL_CISCO_INSECURE=1`.

## MCP server

`--mcp` speaks line-delimited JSON-RPC 2.0 on `stdin` and `stdout`. It works with any MCP-compatible client, including your own local model.

| Tool | Returns |
|---|---|
| `tul_interfaces` | Interfaces with RX/TX counters |
| `tul_routes` | IPv4 routes and default gateway |
| `tul_sockets` | Active TCP and UDP sockets |
| `tul_arp` | ARP table |
| `tul_nat_probe` | UPnP and double-NAT report with a SHA-256 receipt |
| `tul_cisco_restconf` | IOS-XE RESTCONF query |
| `tul_net_calc` | CIDR, JA4, RTBH, and FlowSpec tools |

```bash
printf '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}\n' | ./build/tul-netshell --mcp
```

Set a token to reject requests without a matching `params.auth_token`:

```bash
TUL_MCP_TOKEN="<secret>" ./build/tul-netshell --mcp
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
| `src/main.c` | Entry point and options |
| `src/tui.c`, `src/term_raw.c` | Terminal UI on raw `termios` and ANSI |
| `src/os_bridge.c` | `/proc/net/*` and `getifaddrs()` |
| `src/net_probe.c` | SSDP, UPnP, NAT, DNS, TCP |
| `src/cisco_restconf.c` | RESTCONF client (RFC 8040) |
| `src/tul_util.c` | CIDR, MAC, JA4, Base64, SHA-256, config previews |
| `src/mcp_server.c` | MCP server |
| `ebpf/tul_xdp_drop.c` | XDP filter |
| `tests/` | Unit tests |

## Limits

- Sends no `POST`, `PATCH`, or `DELETE` to IOS-XE devices.
- Tested on Linux x86-64 only. Windows is not supported yet.
- Do not use it with production credentials outside your own lab.

## License

MIT, see [`LICENSE`](LICENSE). `ebpf/tul_xdp_drop.c` is Dual BSD/GPL.