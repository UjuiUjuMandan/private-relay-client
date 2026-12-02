# socksfwd

Tiny forwarder: listens as an **HTTP CONNECT proxy**, dials out through a
**SOCKS5** upstream. Lets openssl s_client (and any CONNECT-only tool) use
socks5h exits.

Usage: `fwd <listen-addr> <socks5-upstream>`
Example: `fwd 127.0.0.1:36794 127.0.0.1:8763` then
`openssl s_client -connect mask-h2.icloud.com:443 -proxy 127.0.0.1:36794 \
  -servername mask-h2.icloud.com -alpn h2 -enable_server_rpk -tls1_3`

Build: `go build -o fwd .`
