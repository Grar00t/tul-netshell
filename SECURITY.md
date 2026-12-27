# Security Policy

`tul-netshell` is a strictly read-only network diagnostics and config-preview tool:

1. `src/cisco_restconf.c` executes `GET` requests only (RFC 8040).
2. TLS certificate verification is enabled by default (`TUL_CISCO_INSECURE=1` for lab use only).
3. Kernel state is read directly from `/proc/net/*`, `getifaddrs()`, and `AF_NETLINK` without spawning child processes.
4. `TUL_MCP_TOKEN` enables constant-time token verification in `--mcp` mode.
5. `ebpf/tul_xdp_drop.c` is not auto-loaded by the binary and requires `CAP_BPF` and `CAP_NET_ADMIN` to attach.

