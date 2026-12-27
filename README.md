# tul-netshell

Read-only network diagnostics terminal shell, Cisco IOS-XE RESTCONF client, eBPF/XDP prefix filter, and MCP `stdio` server written in C99.

Single native binary (~87 KB on Linux x86-64). No Python, no Node.js, no embedded HTTP server.

## Layout

- **Direct-terminal TUI (`src/tui.c`, `src/term_raw.c`):** Raw POSIX `termios` + VT100/ANSI 4-zone dark layout (telemetry header, module tabs, scrollable table with SHA-256 receipt, bottom `:: Command execute ::` allowlisted prompt).
- **Linux OS bridge (`src/os_bridge.c`):** Parses `/proc/net/route`, `/proc/net/tcp`, `/proc/net/udp`, `/proc/net/arp`, `/proc/net/dev`, and `getifaddrs()` directly without spawning a shell.
- **LAN / NAT / UPnP probe (`src/net_probe.c`):** Sends UDP SSDP `M-SEARCH` (unicast to gateway + `239.255.255.250:1900`), parses `rootDesc.xml` (`WANIPConnection:1/2`, `WANPPPConnection:1`), queries `GetExternalIPAddress` and `GetStatusInfo`, detects RFC 1918 double-NAT / RFC 6598 CGNAT, and hashes the JSON report with SHA-256. Also provides DNS A lookup and non-blocking TCP port probes.
- **Cisco IOS-XE RESTCONF (`src/cisco_restconf.c`):** Read-only `HTTPS GET` (`Accept: application/yang-data+json`, RFC 8040) for `ietf-interfaces:interfaces`, `Cisco-IOS-XE-interfaces-oper:interfaces`, `ietf-routing:routing-state`, `Cisco-IOS-XE-native:native/hostname`, and `ip-route-interface-forwarding-list` (including RFC 8040 comma-separated multi-key `=prefix,mask` lookups). Strict TLS verification enabled by default.
- **RFC / fingerprint utilities (`src/tul_util.c`):** IPv4/CIDR + Cisco wildcard mask calculator, IEEE/Cisco MAC validator, JA4 TLS fingerprint parser, Base64, FIPS 180-4 SHA-256, and read-only IOS-XE config preview generators for RFC 5635 S-RTBH and RFC 8955 BGP FlowSpec.
- **MCP `stdio` server (`src/mcp_server.c`):** Line-delimited JSON-RPC 2.0 (`protocolVersion: "2025-11-25"`) over `stdin`/`stdout` exposing 7 read-only tools for MCP Inspector, Claude CLI, or Gemini CLI.
- **eBPF/XDP prefix drop filter (`ebpf/tul_xdp_drop.c`):** Linux XDP program using `BPF_MAP_TYPE_LPM_TRIE` and per-CPU pass/drop counters for IPv4 (with up to two 802.1Q/QinQ VLAN tags) matching the same prefixes used in RTBH/FlowSpec rules.

## Build and test

Requires a C99 compiler and `libcurl` development headers (`clang` + `libbpf-dev` optional for the XDP target).

```sh
make
make test
make san   # -fsanitize=address,undefined -fno-sanitize-recover=all
make xdp   # builds build/tul_xdp_drop.o (target bpf)
```

## Usage

Interactive terminal TUI:

```sh
./build/tul-netshell
```

One-shot read-only CLI:

```sh
./build/tul-netshell --cmd "summary"
./build/tul-netshell --cmd "routes" --json
./build/tul-netshell --cmd "nat ext" --json
./build/tul-netshell --cmd "cidr 192.168.0.139/24"
./build/tul-netshell --cmd "ja4 t13d1516h2_8daaf6152771_e5627efa2ab1"
./build/tul-netshell --cmd "rtbh 203.0.113.0/24 65535:666"
./build/tul-netshell --cmd "flowspec 203.0.113.0/24 udp 53"
```

Cisco IOS-XE RESTCONF (read-only):

```sh
export TUL_CISCO_HOST="sandbox-iosxe-latest-1.cisco.com"
export TUL_CISCO_USER="developer"
export TUL_CISCO_PASS="<password>"
# export TUL_CISCO_INSECURE=1  # lab self-signed certs only
./build/tul-netshell --cmd "cisco interfaces-oper"
./build/tul-netshell --cmd "cisco static-routes"
./build/tul-netshell --cmd "cisco static-route 203.0.113.0/24"
```

MCP `stdio` mode:

```sh
printf '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n' | ./build/tul-netshell --mcp
printf '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}\n' | ./build/tul-netshell --mcp
# Optional local-client token binding (rejects requests without matching params.auth_token):
TUL_MCP_TOKEN="<secret>" ./build/tul-netshell --mcp
```

## Scope and limits

- Strictly read-only: no device configuration writes, no `POST`/`PATCH`/`DELETE` to routers, and shell metacharacters are rejected.
- Tested on Linux x86-64. Windows PowerShell/Console VT support is not yet implemented.
- `ebpf/tul_xdp_drop.c` builds a verified BPF ELF object (`build/tul_xdp_drop.o`); attaching to an interface requires `CAP_BPF`/`CAP_NET_ADMIN` via `ip link set dev <iface> xdp obj build/tul_xdp_drop.o sec xdp` or `bpftool`.

## License

MIT for userspace sources (`LICENSE`); `ebpf/tul_xdp_drop.c` is `Dual BSD/GPL` as required by the Linux BPF verifier.
