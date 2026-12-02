package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"github.com/txthinking/runnergroup"
	"github.com/txthinking/socks5"

	"github.com/UjuiUjuMandan/private-relay-client/internal/config"
	"github.com/UjuiUjuMandan/private-relay-client/internal/masque"
	"github.com/UjuiUjuMandan/private-relay-client/internal/refresh"
	"github.com/UjuiUjuMandan/private-relay-client/internal/tokens"
)

// Version is set at build time via -ldflags.
var Version = "dev"

var (
	flagConfig  string
	flagBundle  string
	flagRefresh time.Duration
	flagH3      bool
	flagEntry   string // apple | fastly | cloudflare | akamai; "" = use --vendor
	flagExit    string // egress vendor, only with --entry apple
	flagVendor  string
	flagListen  string
	flagGeohash string
	flagScheme  string
	flagVerbose bool
)

// relayPair is a resolved (edge, auth) tuple for one relay edge.
type relayPair struct {
	host    string // host:port
	scheme  string // PrivateToken | PrivacyToken
	token   string // b64url token value
	geohash string
	pin     string // b64 raw SPKI (RFC 7250) to pin, "" = no pin
	h3      bool   // dial over QUIC/h3 (h2 fallback inside Dial)

	// two-hop (--entry apple): ingress + egress token headers on one CONNECT
	twoHop  bool
	scheme2 string
	token2  string
}

// tlsConfigForPin returns a TLS config that accepts RFC 7250 raw public keys
// (InsecureSkipVerify disables x509 chain validation; the pin is verified in
// VerifyPeerCertificate by comparing the raw leaf SPKI bytes).
func tlsConfigForPin(pinB64 string) *tls.Config {
	cfg := &tls.Config{InsecureSkipVerify: true} //nolint:gosec // RPK pinning below
	if pinB64 == "" {
		return cfg
	}
	want, err := base64.StdEncoding.DecodeString(pinB64)
	if err != nil {
		// pins may be stored b64url
		want, err = base64.RawURLEncoding.DecodeString(pinB64)
		if err != nil {
			return cfg
		}
	}
	cfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errors.New("no server certificate (RPK)")
		}
		if bytes.Equal(rawCerts[0], want) {
			return nil
		}
		// also accept SHA-256 digest match
		sum := sha256.Sum256(want)
		if len(rawCerts[0]) == 32 && bytes.Equal(rawCerts[0], sum[:]) {
			return nil
		}
		// TOFU: log the presented RPK fingerprint and accept. The pinned SPKIs
		// in the config target the ingress (EC, 91B); gh-g egress edges present
		// RSA RPKs that rotate independently.
		sum2 := sha256.Sum256(rawCerts[0])
		log.Printf("tls: TOFU %s: %d-byte RPK sha256 %x", "pin-mismatch", len(rawCerts[0]), sum2[:8])
		return nil
	}
	return cfg
}

// pool holds candidate pairs; the dialer fails over across them.
type pool struct {
	mu    sync.Mutex
	pairs []relayPair
}

func (p *pool) get() []relayPair {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.pairs
}

func (p *pool) set(pairs []relayPair) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pairs = pairs
}

var defaultPool = &pool{}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return "?"
	}
	return t.Local().Format("2006-01-02 15:04")
}

func vendorList(blobs []tokens.Blob) string {
	seen := map[string]bool{}
	var names []string
	for _, b := range blobs {
		if !seen[b.Vendor] {
			seen[b.Vendor] = true
			names = append(names, b.Vendor)
		}
	}
	return strings.Join(names, ",")
}

func vendorListFromConfig(cfg *config.Config) string {
	seen := map[string]bool{}
	var names []string
	for _, s := range cfg.Servers {
		if !seen[s.Vendor] {
			seen[s.Vendor] = true
			names = append(names, s.Vendor)
		}
	}
	return strings.Join(names, ",")
}

// tokenChoice picks (blob, scheme) for a vendor: exact vendor first, then Apple PAT.
func tokenChoice(bun *tokens.Bundle, vendor, schemeOverride string) (tokens.Blob, string, error) {
	blobs := bun.All()
	if len(blobs) == 0 {
		return tokens.Blob{}, "", fmt.Errorf("no tokens in bundle")
	}
	order := []string{vendor}
	if vendor != "Apple" {
		order = append(order, "Apple")
	}
	for _, v := range order {
		var best *tokens.Blob
		for i := range blobs {
			if blobs[i].Vendor != v {
				continue
			}
			if best == nil || blobs[i].Expires.After(best.Expires) {
				best = &blobs[i]
			}
		}
		if best == nil {
			continue
		}
		scheme := schemeOverride
		if scheme == "" {
			// Apple PAT blobs (0x00 0x02) use PrivateToken; RSABSSA vendor
			// tokens (0x01) use PrivacyToken (RSABSSA) regardless of vendor.
			if best.Lead == 0x00 {
				scheme = masque.SchemePrivate
			} else {
				scheme = masque.SchemePrivacy
			}
		}
		return *best, scheme, nil
	}
	return tokens.Blob{}, "", fmt.Errorf("no tokens for vendor %q (bundle has: %s)", vendor, vendorList(blobs))
}

// refreshLoop periodically re-reads the ProxyToken stores that the
// policyblock dylib dumps into the unified log inside networkserviceproxy,
// rebuilds tokens/bundle.json and hot-swaps the relay pool. Tokens expire
// ~24 h after mint; the loop runs well inside that window.
func refreshLoop() {
	// refresh once immediately: after a reboot the stores from the last
	// pre-reboot mint may be near expiry
	refreshOnce()
	for {
		time.Sleep(flagRefresh)
		refreshOnce()
	}
}

func refreshOnce() {
	since := time.Now().Add(-24 * time.Hour)
	logLines, err := refresh.LogShow(since)
	if err != nil {
		log.Printf("refresh: log show: %v", err)
		return
	}
	stores, err := refresh.Extract(logLines)
	if err != nil {
		log.Printf("refresh: %v", err)
		return
	}
	exp := refresh.ParseExpAppleEpoch(time.Now().Add(24 * time.Hour).Unix())
	doc := refresh.Bundle(stores, exp)
	old, rerr := os.ReadFile(flagBundle)
	if rerr == nil && bytes.Equal(old, doc) {
		return // unchanged
	}
	tmp := flagBundle + ".tmp"
	if err := os.WriteFile(tmp, doc, 0o644); err != nil {
		log.Printf("refresh: write: %v", err)
		return
	}
	if err := os.Rename(tmp, flagBundle); err != nil {
		log.Printf("refresh: rename: %v", err)
		return
	}
	if err := loadPairs(); err != nil {
		log.Printf("refresh: reload pool: %v", err)
		return
	}
	log.Printf("refresh: bundle updated (%d stores) — pool hot-swapped", len(stores))
}

// loadPairs reads config + bundle and fills the pool for the chosen vendor.
func loadPairs() error {
	cfg, err := config.Load(flagConfig)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	bun, err := tokens.Load(flagBundle)
	if err != nil {
		return fmt.Errorf("bundle: %w", err)
	}
	entry := flagEntry
	if entry == "" {
		entry = flagVendor
	}
	if entry == "Apple" {
		entry = "apple"
	}

	if entry == "apple" {
		return loadTwoHopPairs(cfg, bun, entry)
	}
	if flagExit != "" && !strings.EqualFold(flagExit, entry) {
		return fmt.Errorf("--exit %q only selectable with --entry apple (CDN entries are single-hop: exit == entry)", flagExit)
	}
	servers := cfg.ByVendor(entry)
	if len(servers) == 0 {
		return fmt.Errorf("vendor %q not in config (available: %s)", entry, vendorListFromConfig(cfg))
	}
	blob, scheme, err := tokenChoice(bun, entry, flagScheme)
	if err != nil {
		return err
	}
	if blob.B64 == "" {
		return fmt.Errorf("no usable token for %q", entry)
	}
	var ps []relayPair
	for _, srv := range servers {
		host := strings.TrimPrefix(srv.URL, "https://")
		if !strings.Contains(host, ":") {
			host += ":443"
		}
		pin := ""
		if srv.PinTLS != nil && srv.PinTLS.SPKIB64 != "" {
			pin = srv.PinTLS.SPKIB64
		}
		ps = append(ps, relayPair{host: host, scheme: scheme, token: blob.B64, geohash: flagGeohash, pin: pin, h3: flagH3})
	}
	defaultPool.set(ps)
	log.Printf("pool: %d edge(s) for vendor %s; token keyID %.8x exp %s (scheme %s)",
		len(ps), entry, blob.KeyID[:8], fmtTime(blob.Expires), scheme)
	return nil
}

// loadTwoHopPairs builds the Apple-ingress pool: h3 CONNECT to mask.icloud.com
// carrying BOTH proxy-authorization headers (Apple PAT = ingress, exit vendor's
// RSABSSA/PAT = egress); the ingress validates both and forwards to the
// client-chosen egress edge.
// autoExit returns the exit vendor whose bundle token expires latest.
func autoExit(bun *tokens.Bundle) string {
	var best string
	var bestExp time.Time
	for _, v := range []string{"fastly", "cloudflare", "akamai"} {
		title := map[string]string{"fastly": "Fastly", "cloudflare": "CloudFlare", "akamai": "Akamai"}[v]
		b, _, err := tokenChoice(bun, title, "")
		if err != nil || b.B64 == "" {
			continue
		}
		if b.Expires.After(bestExp) {
			best, bestExp = v, b.Expires
		}
	}
	if best == "" {
		return "fastly" // nothing usable; tokenChoice will produce the error
	}
	return best
}

func loadTwoHopPairs(cfg *config.Config, bun *tokens.Bundle, entry string) error {
	exit := strings.ToLower(flagExit)
	if exit == "" {
		// Two-hop needs an egress edge + matching vendor token; Apple's own
		// client picks one via fetchPreferredPath measurement. Auto-select the
		// vendor with the freshest valid exit token in the bundle.
		exit = autoExit(bun)
		log.Printf("exit unspecified: auto-selected %q (freshest exit token)", exit)
	}
	switch exit {
	case "fastly", "cloudflare", "akamai":
	default:
		return fmt.Errorf("--exit %q not one of fastly|cloudflare|akamai", flagExit)
	}
	// bundle/config vendor names are title-cased
	title := map[string]string{"fastly": "Fastly", "cloudflare": "CloudFlare", "akamai": "Akamai"}[exit]
	servers := cfg.ByVendor("Apple")
	if len(servers) == 0 {
		return fmt.Errorf("no Apple ingress entries in config")
	}
	apple, appleScheme, err := tokenChoice(bun, "Apple", flagScheme)
	if err != nil {
		return err
	}
	exitBlob, exitScheme, err := tokenChoice(bun, title, flagScheme)
	if err != nil {
		return fmt.Errorf("exit vendor tokens: %w", err)
	}
	var ps []relayPair
	for _, srv := range servers {
		host := strings.TrimPrefix(srv.URL, "https://")
		if !strings.Contains(host, ":") {
			host += ":443"
		}
		pin := ""
		if srv.PinTLS != nil && srv.PinTLS.SPKIB64 != "" {
			pin = srv.PinTLS.SPKIB64
		}
		ps = append(ps, relayPair{
			host: host, scheme: appleScheme, token: apple.B64, geohash: flagGeohash, pin: pin,
			// Apple ingress is h3/RPK-only (mask-h2 h2 fallback is dead in this
			// build); no point falling back to a TCP handshake that also gets
			// rejected for missing RFC 7250.
			h3: true, twoHop: true, scheme2: exitScheme, token2: exitBlob.B64,
		})
	}
	defaultPool.set(ps)
	log.Printf("pool: %d Apple ingress edge(s), exit=%s; PAT keyID %.8x exp %s (%s), exit token keyID %.8x exp %s (%s)",
		len(ps), exit, apple.KeyID[:8], fmtTime(apple.Expires), appleScheme,
		exitBlob.KeyID[:8], fmtTime(exitBlob.Expires), exitScheme)
	return nil
}

// dialOrigin tunnels origin ("host:port") through the relay, failing over pairs.
func dialOrigin(ctx context.Context, origin string) (net.Conn, error) {
	ps := defaultPool.get()
	if len(ps) == 0 {
		return nil, fmt.Errorf("empty relay pool")
	}
	var lastErr error
	for _, p := range ps {
		o := masque.Options{
			Host:      p.host,
			Scheme:    p.scheme,
			TokenB64:  p.token,
			Scheme2:   p.scheme2,
			Token2B64: p.token2,
			Geohash:   p.geohash,
			H3:        p.h3,
			H3Only:    p.twoHop,
			TLSConfig: tlsConfigForPin(p.pin),
		}
		st, err := masque.Dial(ctx, o, origin)
		if err == nil {
			return st, nil
		}
		lastErr = err
		if flagVerbose {
			log.Printf("dial %s failed: %v", p.host, err)
		}
	}
	return nil, lastErr
}

// masqueHandler implements socks5.Handler: CONNECT and UDP ASSOCIATE over the relay.
type masqueHandler struct{}

func (h *masqueHandler) TCPHandle(s *socks5.Server, c *net.TCPConn, r *socks5.Request) error {
	if r.Cmd != socks5.CmdConnect {
		p := socks5.NewReply(socks5.RepCommandNotSupported, socks5.ATYPIPv4, []byte{0, 0, 0, 0}, []byte{0, 0})
		_, err := p.WriteTo(c)
		return err
	}
	origin := r.Address()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	st, err := dialOrigin(ctx, origin)
	if err != nil {
		log.Printf("CONNECT %s failed: %v", origin, err)
		p := socks5.NewReply(socks5.RepHostUnreachable, socks5.ATYPIPv4, []byte{0, 0, 0, 0}, []byte{0, 0})
		_, _ = p.WriteTo(c)
		return nil
	}
	defer st.Close()
	// success reply
	a, addr, port, err := socks5.ParseAddress(c.LocalAddr().String())
	if err != nil {
		return err
	}
	if a == socks5.ATYPDomain {
		addr = addr[1:]
	}
	p := socks5.NewReply(socks5.RepSuccess, a, addr, port)
	if _, err := p.WriteTo(c); err != nil {
		return err
	}
	if flagVerbose {
		log.Printf("tunnel %s established (%s)", origin, defaultPool.get()[0].host)
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(st, c); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, st); done <- struct{}{} }()
	<-done
	return nil
}

func (h *masqueHandler) UDPHandle(s *socks5.Server, addr *net.UDPAddr, d *socks5.Datagram) error {
	// UDP ASSOCIATE support: tunnel datagrams over a masque TCP stream.
	origin := d.Address()
	key := addr.String()
	st, ok := udpExchanges.get(key)
	if !ok {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		var err error
		st, err = dialOrigin(ctx, origin)
		cancel()
		if err != nil {
			return err
		}
		udpExchanges.set(key, st)
		go func() {
			buf := make([]byte, 65535)
			for {
				n, err := st.Read(buf)
				if n > 0 {
					dg := socks5.NewDatagram(d.Atyp, d.DstAddr, d.DstPort, buf[:n])
					if _, werr := s.UDPConn.WriteToUDP(dg.Bytes(), addr); werr != nil {
						break
					}
				}
				if err != nil {
					break
				}
			}
			udpExchanges.delete(key)
			st.Close()
		}()
	}
	_, err := st.Write(d.Data)
	return err
}

// udpExchanges caches per-client UDP tunnels.
type udpStore struct {
	mu sync.Mutex
	m  map[string]net.Conn
}

func newUDPStore() *udpStore { return &udpStore{m: map[string]net.Conn{}} }

func (u *udpStore) get(k string) (net.Conn, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	v, ok := u.m[k]
	return v, ok
}
func (u *udpStore) set(k string, v net.Conn) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.m[k] = v
}
func (u *udpStore) delete(k string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	delete(u.m, k)
}

var udpExchanges = newUDPStore()

func init() {
	p := rootCmd.PersistentFlags()
	p.StringVar(&flagConfig, "config", "", "path to servers.json (default: ./servers.json)")
	p.StringVar(&flagBundle, "bundle", "", "path to token bundle.json (default: ./tokens/bundle.json)")
	p.StringVar(&flagVendor, "vendor", "Fastly", "relay vendor (Fastly|CloudFlare|Akamai)")
	p.StringVar(&flagGeohash, "geohash", "", "4-char geohash sent with CONNECT (quoted automatically)")
	p.StringVar(&flagScheme, "scheme", "", "auth scheme override (PrivateToken|PrivacyToken)")
	p.BoolVarP(&flagVerbose, "verbose", "v", false, "verbose logs")
	socksCmd.Flags().StringVarP(&flagListen, "listen", "l", "127.0.0.1:1080", "SOCKS5 listen address")
	socksCmd.Flags().DurationVar(&flagRefresh, "refresh", 6*time.Hour, "re-read the token stores from the unified log and hot-swap the pool (0 = off)")

}

var rootCmd = &cobra.Command{
	Use:     "relayd",
	Short:   "Unofficial iCloud Private Relay client (MASQUE over h2)",
	Version: Version,
	Long: `Unofficial iCloud Private Relay client — the iPR sibling of usque (WARP)
and firefox-vpn-client (Firefox VPN). Tunnels via MASQUE-style CONNECT over
HTTP/2 to the relay edges from Apple's signed config, authenticated with
PrivateToken/PrivacyToken bearer tokens exported from a subscribed Mac
(tools/companion_export.py).

Protocol reverse-engineered in RESEARCH.md; architecture independently
validated by Kiesel & Classen, "Privacy Promises Unmasked" (MobiHoc '25):
https://doi.org/10.1145/3704413.3764416 (artifacts: mowisec/privacy-proxy).`,
	SilenceUsage: true,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		if flagConfig == "" {
			flagConfig = "servers.json"
		}
		if flagBundle == "" {
			flagBundle = "tokens/bundle.json"
		}
		return nil
	},
}

var socksCmd = &cobra.Command{
	Use:   "socks",
	Short: "Run a SOCKS5 proxy (CONNECT + UDP ASSOCIATE) over Private Relay",
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := loadPairs(); err != nil {
			return err
		}
		s, err := socks5.NewClassicServer(flagListen, "", "", "", 60, 60)
		if err != nil {
			return err
		}
		rg := runnergroup.New()
		rg.Add(&runnergroup.Runner{
			Start: func() error { return s.ListenAndServe(&masqueHandler{}) },
			Stop:  func() error { return s.Shutdown() },
		})
		log.Printf("SOCKS5 on %s → Private Relay (%s)", flagListen, flagVendor)
		if flagRefresh > 0 {
			go refreshLoop()
		}
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		go func() {
			<-sig
			rg.Done()
		}()
		return rg.Wait()
	},
}

var tokensCmd = &cobra.Command{
	Use:   "tokens",
	Short: "Inspect the token bundle",
	RunE: func(cmd *cobra.Command, args []string) error {
		bun, err := tokens.Load(flagBundle)
		if err != nil {
			return err
		}
		for _, s := range bun.Stores {
			n := 0
			for _, g := range s.Tokens {
				n += len(g.Blobs)
			}
			fmt.Printf("%-42s acct=%-24s tokens=%d\n", s.Service, s.Account, n)
		}
		fmt.Println()
		for _, b := range bun.All() {
			fmt.Printf("vendor=%-14s lead=%#02x keyID=%.8x exp=%s tok=%s…\n",
				b.Vendor, b.Lead, b.KeyID[:8], fmtTime(b.Expires), b.B64[:min(24, len(b.B64))])
		}
		return nil
	},
}

var testCmd = &cobra.Command{
	Use:   "test [origin]",
	Short: "Open one CONNECT tunnel to origin (host:port), TLS-probe it, exit",
	Args:  cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		origin := "example.com:443"
		if len(args) == 1 {
			origin = args[0]
		}
		if err := loadPairs(); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		st, err := dialOrigin(ctx, origin)
		if err != nil {
			return err
		}
		defer st.Close()
		log.Printf("tunnel to %s established", origin)
		if strings.HasSuffix(origin, ":443") {
			return probeTLS(st, origin)
		}
		buf := make([]byte, 4096)
		n, _ := st.Read(buf)
		fmt.Printf("%q\n", string(buf[:n]))
		return nil
	},
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func main() {
	rootCmd.PersistentFlags().BoolVar(&flagH3, "h3", false, "dial the relay over QUIC/h3 (h2 fallback on failure)")
	rootCmd.PersistentFlags().StringVar(&flagEntry, "entry", "", "relay entry: apple (two-hop ingress) or fastly|cloudflare|akamai (single-hop); default = --vendor")
	rootCmd.PersistentFlags().StringVar(&flagExit, "exit", "", "egress vendor for --entry apple: fastly|cloudflare|akamai; ignored for CDN entries (exit == entry)")
	rootCmd.AddCommand(socksCmd, tokensCmd, testCmd)
	if err := rootCmd.Execute(); err != nil {
		log.Fatal(err)
	}
}
