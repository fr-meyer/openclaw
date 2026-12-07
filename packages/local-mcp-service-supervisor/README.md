# Local MCP Service Supervisor

`@openclaw/local-mcp-service-supervisor` preserves reusable, Linux-oriented safety primitives for
supervising local HTTP MCP processes.

It provides:

- strict service-plan validation with absolute executable and state paths;
- loopback-only listener verification from `/proc/net/tcp` and `/proc/net/tcp6` snapshots;
- strict PID and command-line identity checks before process control;
- bounded loopback health probes that do not follow redirects;
- rejection of `.env` and `--env-file` process arguments;
- deterministic redaction for common credential-bearing log fields;
- safe start-plan construction without shell interpolation.

The package does not contain a service registry, production ports, host paths, credentials, or
deployment commands. Callers remain responsible for choosing a process manager and for resolving
secrets through an approved protected store.

### Proc snapshot producer contract

Linux proc IPv4 and IPv6 addresses encode each 32-bit word in the producing host's native endianness.
The optional third argument to `parseProcNetTcp` and optional `producerEndianness` field of
`assertOnlyLoopbackListeners` accept `"LE"` or `"BE"` and default to `node:os.endianness()`
for local snapshots. Remote or archived snapshot callers must explicitly supply the producer's
endianness, never infer it from an address. Both snapshots must come from the same producer.
Both families are decoded before comparison with exact canonical `127.0.0.1` or `::1`.
The opposite-endian spelling is not also accepted; no broader IPv4 loopback range is admitted.
