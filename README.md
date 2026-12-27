# tul-netshell

Read-only network diagnostics for Linux, in C99. One ∼87 KB binary: terminal UI, one-shot CLI, and MCP `stdio` server.

![C99](docs/badges/c99.svg)
![Linux x86-64](docs/badges/linux-x86-64.svg)
![eBPF/XDP](docs/badges/ebpf-xdp.svg)
![Cisco IOS-XE RESTCONF](docs/badges/cisco-ios-xe-restconf.svg)
![MCP 2025-11-25](docs/badges/mcp-2025-11-25.svg)
![Read-Only](docs/badges/read-only.svg)
![License](docs/badges/license.svg)

![tul-netshell showing a BGP FlowSpec config preview](docs/terminal.svg)

## Build

Needs a C99 compiler and `libcurl` headers. The XDP target also needs `clang` and `libbpf-dev`.

```bash
make        # build/tul-netshell
make test
make san    # ASan + UBSan
make xdp    # build/tul_xdp_drop.o
```

## Use

```bash
./build/tul-netshell                          # terminal UI
./build/tul-netshell --cmd "summary"
./build/tul-netshell --cmd "routes" --json
./build/tul-netshell --cmd "nat ext" --json
./build/tul-netshell --cmd "cidr 192.168.0.139/24"
./build/tul-netshell --cmd "ja4 t13d1516h2_8daaf6152771_e5627efa2ab1"
```

RTBH and FlowSpec commands print an IOS-XE config preview. Nothing is sent to a device.

```bash
./build/tul-netshell --cmd "rtbh 203.0.113.0/24 65535:666"
./build/tul-netshell --cmd "flowspec 203.0.113.0/24 udp 53"
```

### Cisco IOS-XE

```bash
export TUL_CISCO_HOST="<host>"
export TUL_CISCO_USER="<username>"
export TUL_CISCO_PASS="<password>"
# export TUL_CISCO_INSECURE=1   # lab self-signed certs only

./build/tul-netshell --cmd "cisco interfaces-oper"
./build/tul-netshell --cmd "cisco static-routes"
./build/tul-netshell --cmd "cisco static-route 203.0.113.0/24"
```

### MCP

Seven read-only tools over line-delimited JSON-RPC 2.0, for any MCP-compatible client.

```bash
printf '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}\n' | ./build/tul-netshell --mcp

# Reject requests without a matching params.auth_token
TUL_MCP_TOKEN="<secret>" ./build/tul-netshell --mcp
```

## Source

| Path | What it does |
|---|---|
| `src/tui.c`, `src/term_raw.c` | Terminal UI on raw `termios` and ANSI |
| `src/os_bridge.c` | Reads `/proc/net/*` and `getifaddrs()`; no shell |
| `src/net_probe.c` | SSDP/UPnP, double-NAT and CGNAT detection, DNS A, TCP ports |
| `src/cisco_restconf.c` | RESTCONF `GET` client (RFC 8040) |
| `src/tul_util.c` | CIDR, MAC, JA4, Base64, SHA-256, RTBH and FlowSpec previews |
| `src/mcp_server.c` | MCP `stdio` server |
| `ebpf/tul_xdp_drop.c` | XDP IPv4 prefix drop filter (LPM trie, up to two VLAN tags) |

## Limits

- No `POST`, `PATCH`, or `DELETE` to routers. Shell metacharacters are rejected.
- TLS verification is on by default.
- Tested on Linux x86-64 only. No Windows support yet.
- `make xdp` only builds the filter. Attaching it needs `CAP_BPF`/`CAP_NET_ADMIN` and can drop live traffic:

```bash
ip link set dev <iface> xdp obj build/tul_xdp_drop.o sec xdp
```

Do not use it with production credentials outside your own lab.

## License

MIT ([`LICENSE`](LICENSE)). `ebpf/tul_xdp_drop.c` is Dual BSD/GPL.