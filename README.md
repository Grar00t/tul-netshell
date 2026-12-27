````markdown
<div align="center">

# tul-netshell

**A ∼87 KB native C99 binary (no Python, no Node.js, no shell spawning, no embedded HTTP server) uniting direct Linux `/proc` telemetry, LAN/UPnP probing, Cisco IOS-XE RESTCONF, eBPF/XDP prefix filtering, and a 7-tool read-only MCP `stdio` server for your custom local model.**

![C99](https://img.shields.io/badge/C99-Native_Binary-3B82F6?style=flat-square&labelColor=1F2937)
![Linux x86-64](https://img.shields.io/badge/Linux-x86--64-10B981?style=flat-square&labelColor=1F2937)
![eBPF/XDP](https://img.shields.io/badge/eBPF%2FXDP-LPM_Trie-06B6D4?style=flat-square&labelColor=1F2937)
![Cisco IOS-XE RESTCONF](https://img.shields.io/badge/Cisco_IOS--XE-RESTCONF-3B82F6?style=flat-square&labelColor=1F2937)
![MCP 2025-11-25](https://img.shields.io/badge/MCP-2025--11--25-06B6D4?style=flat-square&labelColor=1F2937)
![Read-Only](https://img.shields.io/badge/Mode-Read--Only-DC2626?style=flat-square&labelColor=1F2937)
![License: MIT / Dual BSD-GPL](https://img.shields.io/badge/License-MIT_%2F_Dual_BSD--GPL-10B981?style=flat-square&labelColor=1F2937)

[Why `tul-netshell`?](#why-tul-netshell) · [Architecture](#architecture) · [Modules & Layout](#modules--layout) · [Quick Start](#quick-start-build--test) · [Usage](#usage) · [Security Model](#security-model-scope--limits) · [License](#license)

</div>

## Why `tul-netshell`?

- **Single ∼87 KB native binary, zero heavy runtimes:** Compiled C99 with minimal native dependencies: `libcurl`, plus optional `clang` and `libbpf-dev` for the XDP object. No Python interpreter, no Node.js runtime, and no embedded HTTP server.
- **Direct kernel and protocol reads without shell spawning:** Reads Linux `/proc/net/*` tables and `getifaddrs()` directly in-process rather than shelling out to external CLI wrappers.
- **Strictly read-only operational posture:** Uses only `HTTPS GET` against Cisco IOS-XE RESTCONF, generates S-RTBH and BGP FlowSpec config previews without pushing them, rejects shell metacharacters, and stamps the TUI table and NAT reports with SHA-256.
- **Native MCP `stdio` integration:** Exposes 7 read-only tools over line-delimited JSON-RPC 2.0 (`2025-11-25`) on `stdin`/`stdout` for any MCP-compatible client / your custom local model via MCP.

| Dimension | `tul-netshell` (C99) | Typical Python / Node.js Network Tooling |
|---|---|---|
| **Binary Footprint** | Single ∼87 KB Linux x86-64 native binary | Script files plus an interpreter and package dependencies |
| **Runtime Dependencies** | Zero heavy runtimes (no Python, no Node.js); links `libcurl` | Interpreter or runtime, often with third-party packages |
| **Process Execution** | Parses `/proc/net/*` and `getifaddrs()` directly in-process; no shell spawning | Often invokes subprocess wrappers around system binaries |
| **Operational Safety** | Strictly read-only (`HTTPS GET` only, no `POST`/`PATCH`/`DELETE`), shell metacharacter rejection, SHA-256 receipts | Varies by tool; may mix read and write paths |

## Architecture

```text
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
```

The eBPF/XDP object is built and attached separately from the userspace binary.

## Modules & Layout

| Source Path | Component | Responsibilities & Protocols / APIs |
|---|---|---|
| `src/tui.c`, `src/term_raw.c` | Direct-Terminal TUI | Raw POSIX `termios` + VT100/ANSI 4-zone dark layout: telemetry header, module tabs, scrollable table with SHA-256 receipt, and bottom `:: Command execute::` allowlisted prompt. |
| `src/os_bridge.c` | Linux OS Bridge | Direct parsing of `/proc/net/route`, `/proc/net/tcp`, `/proc/net/udp`, `/proc/net/arp`, `/proc/net/dev`, and `getifaddrs()` with no shell spawning. |
| `src/net_probe.c` | LAN / NAT / UPnP Probe | UDP SSDP `M-SEARCH` (unicast to gateway + `239.255.255.250:1900`), `rootDesc.xml` parsing (`WANIPConnection:1/2`, `WANPPPConnection:1`), `GetExternalIPAddress` and `GetStatusInfo` queries, RFC 1918 double-NAT / RFC 6598 CGNAT detection, SHA-256 hashing of the JSON report, DNS A lookup, and non-blocking TCP port probes. |
| `src/cisco_restconf.c` | Cisco IOS-XE RESTCONF | Read-only `HTTPS GET` (`Accept: application/yang-data+json`, RFC 8040) for `ietf-interfaces:interfaces`, `Cisco-IOS-XE-interfaces-oper:interfaces`, `ietf-routing:routing-state`, `Cisco-IOS-XE-native:native/hostname`, and `ip-route-interface-forwarding-list` (including RFC 8040 comma-separated multi-key `=prefix,mask` lookups). Strict TLS verification enabled by default. |
| `src/tul_util.c` | RFC / Fingerprint Utilities | IPv4/CIDR and Cisco wildcard mask calculator, IEEE/Cisco MAC validator, JA4 TLS fingerprint parser, Base64, FIPS 180-4 SHA-256, and read-only IOS-XE config preview generators for RFC 5635 S-RTBH and RFC 8955 BGP FlowSpec. |
| `src/mcp_server.c` | MCP `stdio` Server | Line-delimited JSON-RPC 2.0 (`protocolVersion: "2025-11-25"`) over `stdin`/`stdout` exposing 7 read-only tools. |
| `ebpf/tul_xdp_drop.c` | eBPF/XDP Prefix Drop Filter | Linux XDP program using `BPF_MAP_TYPE_LPM_TRIE` and per-CPU pass/drop counters for IPv4 (with up to two 802.1Q/QinQ VLAN tags), matching the same prefixes used in RTBH/FlowSpec rules. |

## Quick Start: Build & Test

**Requirements:** a C99 compiler and `libcurl` development headers. `clang` and `libbpf-dev` are optional, for the XDP target only.

```bash
# Build the native userspace binary (./build/tul-netshell)
make

# Run the tests
make test

# Sanitizer target (-fsanitize=address,undefined -fno-sanitize-recover=all)
make san

# Optional: build the eBPF/XDP object (build/tul_xdp_drop.o, target bpf)
make xdp
```

## Usage

### Interactive Terminal TUI

```bash
./build/tul-netshell
```

### One-Shot Read-Only CLI

```bash
./build/tul-netshell --cmd "summary"
./build/tul-netshell --cmd "routes" --json
./build/tul-netshell --cmd "nat ext" --json
./build/tul-netshell --cmd "cidr 192.168.0.139/24"
./build/tul-netshell --cmd "ja4 t13d1516h2_8daaf6152771_e5627efa2ab1"

# Config previews only; nothing is pushed to a device
./build/tul-netshell --cmd "rtbh 203.0.113.0/24 65535:666"
./build/tul-netshell --cmd "flowspec 203.0.113.0/24 udp 53"
```

### Cisco IOS-XE RESTCONF (Read-Only)

Strict TLS verification is enabled by default. Set `TUL_CISCO_INSECURE=1` only for lab devices using self-signed certificates.

```bash
export TUL_CISCO_HOST="<host>"
export TUL_CISCO_USER="<username>"
export TUL_CISCO_PASS="<password>"
# export TUL_CISCO_INSECURE=1 # lab self-signed certs only

./build/tul-netshell --cmd "cisco interfaces-oper"
./build/tul-netshell --cmd "cisco static-routes"
./build/tul-netshell --cmd "cisco static-route 203.0.113.0/24"
```

### MCP `stdio` Mode

Exposes 7 read-only tools over line-delimited JSON-RPC 2.0 (`protocolVersion: "2025-11-25"`) on `stdin`/`stdout` for any MCP-compatible client / your custom local model via MCP.

```bash
# Initialize
printf '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n' | ./build/tul-netshell --mcp

# List the exposed tools
printf '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}\n' | ./build/tul-netshell --mcp

# Optional local-client token binding (rejects requests without matching params.auth_token)
TUL_MCP_TOKEN="<secret>" ./build/tul-netshell --mcp
```

## Security Model, Scope & Limits

- **Strict read-only enforcement:** Performs no device configuration writes and issues no `POST`, `PATCH`, or `DELETE` requests to routers. The TUI prompt (`:: Command execute::`) is allowlisted, and shell metacharacters are rejected.
- **SHA-256 receipts:** The scrollable TUI table carries a SHA-256 receipt, and the LAN/NAT/UPnP JSON report is hashed with FIPS 180-4 SHA-256.
- **Transport security:** Cisco IOS-XE RESTCONF uses strict TLS verification by default. `TUL_CISCO_INSECURE=1` is lab-only, for self-signed certificates.
- **MCP token binding:** With the optional `TUL_MCP_TOKEN` set, requests without a matching `params.auth_token` are rejected.
- **Platform support:** Tested on Linux x86-64. Windows PowerShell/Console VT support is not yet implemented.
- **eBPF/XDP privileges:** `make xdp` only builds `build/tul_xdp_drop.o`. Attaching it to an interface requires `CAP_BPF`/`CAP_NET_ADMIN`, via `bpftool` or the `ip link` command below. Once attached, the filter can drop live traffic on that interface.

```bash
ip link set dev <iface> xdp obj build/tul_xdp_drop.o sec xdp
```

This tool is read-only by design. Do not use it with production credentials outside your own lab.

## License

- **Userspace sources:** MIT (see [`LICENSE`](LICENSE)).
- **Kernel XDP source (`ebpf/tul_xdp_drop.c`):** `Dual BSD/GPL`, a GPL-compatible license declaration for the Linux BPF verifier.
````