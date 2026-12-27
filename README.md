<div align="center">
tul-netshell
A ∼87 KB native C99 binary (no Python, no Node.js, no shell spawning, no embedded HTTP server) uniting direct Linux /proc telemetry, LAN/UPnP probing, Cisco IOS-XE RESTCONF, eBPF/XDP prefix filtering, and a 7-tool read-only MCP stdio server for your custom local model.
Why tul-netshell? · Architecture · Modules & Layout · Quick Start · Usage · Security Model · License
</div>
Why tul-netshell?
 * Single ∼87 KB native binary, zero heavy runtimes: Compiled C99 with minimal native dependencies (libcurl, plus optional clang and libbpf-dev for the XDP object) — no Python interpreter, no Node.js runtime, no package tree, and no embedded HTTP server.
 * Direct kernel & protocol reads without shell spawning: Reads Linux /proc/net/* tables and getifaddrs() directly in-process rather than shelling out to external CLI wrappers, eliminating subshell parsing fragility and command-injection paths.
 * Strictly read-only operational posture: Enforces read-only HTTPS GET against Cisco IOS-XE RESTCONF, generates non-mutating S-RTBH and BGP FlowSpec previews, rejects shell metacharacters, and stamps telemetry views and NAT reports with FIPS 180-4 SHA-256 receipts.
 * Native MCP stdio integration: Exposes 7 read-only diagnostic tools over line-delimited JSON-RPC 2.0 (2025-11-25) on stdin/stdout so any MCP-compatible client or your custom local model via MCP can query host, LAN, and router state directly.
| Dimension | tul-netshell (C99) | Typical Python / Node.js Network Tooling |
|---|---|---|
| Binary Footprint | Single ∼87 KB Linux x86-64 native binary | Multi-file script bundles plus interpreter and package dependencies |
| Runtime Dependencies | Zero heavy runtimes (no Python, no Node.js); links libcurl (clang + libbpf-dev optional for XDP) | Requires managed interpreter runtime, virtual environments, and third-party package ecosystems |
| Process Execution | Parses /proc/net/* and getifaddrs() directly in-process; no shell spawning | Commonly invokes subprocess wrappers around external system binaries |
| Operational Safety | Strictly read-only (HTTPS GET only, no POST/PATCH/DELETE), shell metacharacter rejection, SHA-256 receipts | Often mixes read/write automation paths and relies on caller-enforced discipline |
Architecture
┌───────────────────────────────────────────────────────────────────────────┐
│                                INTERFACES                                 │
│  ┌─────────────────────┐   ┌──────────────┐   ┌────────────────────────┐  │
│  │ Direct-Terminal TUI │   │ One-Shot CLI │   │ MCP stdio JSON-RPC 2.0 │  │
│  └─────────────────────┘   └──────────────┘   └────────────────────────┘  │
└─────────────────────────────────────┬─────────────────────────────────────┘
                                      ▼
┌───────────────────────────────────────────────────────────────────────────┐
│                             CORE C99 ENGINES                              │
│  ┌───────────┐  ┌───────────┐  ┌─────────────────┐  ┌──────────────────┐  │
│  │ OS Bridge │  │ Net Probe │  │ IOS-XE RESTCONF │  │ RFC/Crypto Utils │  │
│  └───────────┘  └───────────┘  └─────────────────┘  └──────────────────┘  │
└─────────────────────────────────────┬─────────────────────────────────────┘
                                      ▼
┌───────────────────────────────────────────────────────────────────────────┐
│                                  TARGETS                                  │
│ ┌──────────────┐ ┌──────────────┐ ┌───────────────┐ ┌───────────────────┐ │
│ │ Linux /proc  │ │  LAN/SSDP/   │ │ Cisco IOS-XE  │ │   Linux Kernel    │ │
│ │ & getifaddrs │ │ UPnP/DNS/TCP │ │   HTTPS GET   │ │ eBPF/XDP LPM Trie │ │
│ └──────────────┘ └──────────────┘ └───────────────┘ └───────────────────┘ │
└───────────────────────────────────────────────────────────────────────────┘

Modules & Layout
| Source Path | Component | Responsibilities & Protocols / APIs |
|---|---|---|
| src/tui.c, src/term_raw.c | Direct-Terminal TUI | Raw POSIX termios + VT100/ANSI 4-zone dark layout: telemetry header, module tabs, scrollable table with SHA-256 receipt, and bottom :: Command execute:: allowlisted prompt. |
| src/os_bridge.c | Linux OS Bridge | Direct in-process parsing of /proc/net/route, /proc/net/tcp, /proc/net/udp, /proc/net/arp, /proc/net/dev, and getifaddrs() with no shell spawning. |
| src/net_probe.c | LAN / NAT / UPnP Probe | UDP SSDP M-SEARCH (unicast to gateway + 239.255.255.250:1900), rootDesc.xml parsing (WANIPConnection:1/2, WANPPPConnection:1), GetExternalIPAddress and GetStatusInfo queries, RFC 1918 double-NAT / RFC 6598 CGNAT detection, SHA-256 JSON report hashing, DNS A lookups, and non-blocking TCP port probes. |
| src/cisco_restconf.c | Cisco IOS-XE RESTCONF | Read-only HTTPS GET (Accept: application/yang-data+json, RFC 8040) for ietf-interfaces:interfaces, Cisco-IOS-XE-interfaces-oper:interfaces, ietf-routing:routing-state, Cisco-IOS-XE-native:native/hostname, and ip-route-interface-forwarding-list (including RFC 8040 comma-separated multi-key =prefix,mask lookups). Strict TLS verification enabled by default. |
| src/tul_util.c | RFC / Fingerprint Utilities | IPv4/CIDR and Cisco wildcard mask calculator, IEEE/Cisco MAC validator, JA4 TLS fingerprint parser, Base64, FIPS 180-4 SHA-256, and read-only IOS-XE config preview generators for RFC 5635 S-RTBH and RFC 8955 BGP FlowSpec. |
| src/mcp_server.c | MCP stdio Server | Line-delimited JSON-RPC 2.0 (protocolVersion: "2025-11-25") over stdin/stdout exposing 7 read-only tools for any MCP-compatible client or your custom local model via MCP. |
| ebpf/tul_xdp_drop.c | eBPF/XDP Prefix Drop Filter | Linux XDP program using BPF_MAP_TYPE_LPM_TRIE and per-CPU pass/drop counters for IPv4 (supporting up to two 802.1Q/QinQ VLAN tags) matching the same prefixes used in RTBH/FlowSpec rules. |
Quick Start: Build & Test
Requirements: A C99 compiler and libcurl development headers (clang and libbpf-dev are optional for the XDP target).
# Build native userspace binary (./build/tul-netshell)
make

# Run test suite
make test

# Build and run with sanitizers (-fsanitize=address,undefined -fno-sanitize-recover=all)
make san

# Build verified eBPF/XDP object (build/tul_xdp_drop.o, target bpf)
make xdp

Usage
Interactive Terminal TUI
./build/tul-netshell

One-Shot Read-Only CLI
./build/tul-netshell --cmd "summary"
./build/tul-netshell --cmd "routes" --json
./build/tul-netshell --cmd "nat ext" --json
./build/tul-netshell --cmd "cidr 192.168.0.139/24"
./build/tul-netshell --cmd "ja4 t13d1516h2_8daaf6152771_e5627efa2ab1"
./build/tul-netshell --cmd "rtbh 203.0.113.0/24 65535:666"
./build/tul-netshell --cmd "flowspec 203.0.113.0/24 udp 53"

Cisco IOS-XE RESTCONF (Read-Only)
Strict TLS verification is enabled by default. Only set TUL_CISCO_INSECURE=1 for lab environments using self-signed certificates.
export TUL_CISCO_HOST="<host>"
export TUL_CISCO_USER="<username>"
export TUL_CISCO_PASS="<password>"
# export TUL_CISCO_INSECURE=1 # lab self-signed certs only

./build/tul-netshell --cmd "cisco interfaces-oper"
./build/tul-netshell --cmd "cisco static-routes"
./build/tul-netshell --cmd "cisco static-route 203.0.113.0/24"

MCP stdio Mode
Exposes 7 read-only tools over line-delimited JSON-RPC 2.0 (protocolVersion: "2025-11-25") on stdin/stdout for integration with any MCP-compatible client or your custom local model via MCP.
# Handshake and tool discovery
printf '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n' | ./build/tul-netshell --mcp
printf '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}\n' | ./build/tul-netshell --mcp

# Optional local-client token binding (rejects requests without matching params.auth_token)
TUL_MCP_TOKEN="<secret>" ./build/tul-netshell --mcp

Security Model, Scope & Limits
 * Strict read-only enforcement: Performs no device configuration writes and issues no POST, PATCH, or DELETE requests to routers. The TUI command prompt (:: Command execute::) is allowlisted, and shell metacharacters are rejected.
 * Integrity receipts: Scrollable TUI tables and NAT/UPnP JSON reports are hashed with FIPS 180-4 SHA-256 for verifiable diagnostic receipts.
 * Transport & MCP authentication: Cisco IOS-XE RESTCONF enforces strict TLS verification by default (TUL_CISCO_INSECURE=1 is lab-only for self-signed certificates). MCP stdio mode supports optional TUL_MCP_TOKEN binding, rejecting requests that omit a matching params.auth_token.
 * Platform support: Tested on Linux x86-64. Windows PowerShell/Console VT support is not yet implemented.
 * eBPF/XDP privileges: ebpf/tul_xdp_drop.c compiles to a verified BPF ELF object (build/tul_xdp_drop.o); attaching it to a network interface requires CAP_BPF / CAP_NET_ADMIN via ip link set dev <iface> xdp obj build/tul_xdp_drop.o sec xdp or bpftool.
 * This tool is read-only by design. Do not use it with production credentials outside your own lab.
License
 * Userspace sources: MIT (see LICENSE).
 * Kernel XDP source (ebpf/tul_xdp_drop.c): Dual BSD/GPL, as required by the Linux BPF verifier.
