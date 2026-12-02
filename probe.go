package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"time"

	"github.com/UjuiUjuMandan/private-relay-client/internal/masque"
)

// probeTLS drives a real TLS 1.3 handshake through an established masque.Stream
// and fetches one HTTP resource — the same end-to-end check as RESEARCH.md §10.
func probeTLS(st *masque.Stream, origin string) error {
	host := origin
	if i := len(host) - 1; i > 0 {
		for j := len(host) - 1; j >= 0; j-- {
			if host[j] == ':' {
				host = host[:j]
				break
			}
		}
	}
	tlsCfg := &tls.Config{ServerName: host, NextProtos: []string{"http/1.1"}}
	tc := tls.Client(st, tlsCfg)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := tc.HandshakeContext(ctx); err != nil {
		return fmt.Errorf("inner TLS handshake: %w", err)
	}
	fmt.Printf("inner TLS OK: alpn=%s leaf=%s\n",
		tc.ConnectionState().NegotiatedProtocol,
		tc.ConnectionState().PeerCertificates[0].Subject)
	req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: relayd-probe/0.1\r\nConnection: close\r\n\r\n", host)
	if _, err := tc.Write([]byte(req)); err != nil {
		return err
	}
	buf := make([]byte, 4096)
	n, err := tc.Read(buf)
	if err != nil && n == 0 {
		return err
	}
	fmt.Printf("response: %q\n", string(buf[:min(n, 200)]))
	_ = io.Discard
	return nil
}
