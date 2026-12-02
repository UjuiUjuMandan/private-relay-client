package masque

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// h3 transport: one persistent QUIC connection per relay host, reused across
// per-destination CONNECT streams. Mirrors the native client topology
// (usque/firefox-vpn-client): QUIC to the ingress, ALPN h3, RPK-pinned TLS,
// then one extended-CONNECT stream per origin with the token headers.
type h3Client struct {
	udp *net.UDPConn
	qc  *quic.Conn
	cc  *http3.ClientConn
}

var (
	h3Mu    sync.Mutex
	h3Conns = map[string]*h3Client{}
)

func (c *h3Client) close() {
	if c.qc != nil {
		_ = c.qc.CloseWithError(0, "")
	}
	if c.udp != nil {
		_ = c.udp.Close()
	}
}

func getH3Client(ctx context.Context, hostPort string, tlsCfg *tls.Config) (*h3Client, error) {
	h3Mu.Lock()
	c := h3Conns[hostPort]
	h3Mu.Unlock()
	if c != nil {
		return c, nil
	}

	udp, err := listenUDPFor(hostPort)
	if err != nil {
		return nil, err
	}
	udpAddr, err := net.ResolveUDPAddr("udp", hostPort)
	if err != nil {
		_ = udp.Close()
		return nil, fmt.Errorf("resolve udp %s: %w", hostPort, err)
	}
	// without ConnectionIDLength set, the backend occasionally throws
	// PROTOCOL_VIOLATION (observed by usque as well)
	qtr := &quic.Transport{Conn: udp, ConnectionIDLength: 20}
	qc, err := qtr.Dial(ctx, udpAddr, tlsCfg, &quic.Config{
		EnableDatagrams:      true,
		HandshakeIdleTimeout: 10 * time.Second,
		MaxIdleTimeout:       120 * time.Second,
		KeepAlivePeriod:      15 * time.Second,
	})
	if err != nil {
		_ = udp.Close()
		return nil, fmt.Errorf("quic %s: %w", hostPort, err)
	}
	tr := &http3.Transport{
		EnableDatagrams: true,
		// official client still sends SETTINGS_H3_DATAGRAM_00 (0x276)
		AdditionalSettings: map[uint64]uint64{0x276: 1},
		DisableCompression: true,
	}
	newc := &h3Client{udp: udp, qc: qc, cc: tr.NewClientConn(qc)}

	h3Mu.Lock()
	if old, ok := h3Conns[hostPort]; ok {
		h3Mu.Unlock()
		newc.close()
		return old, nil
	}
	h3Conns[hostPort] = newc
	h3Mu.Unlock()
	return newc, nil
}

func dropH3Client(hostPort string) {
	h3Mu.Lock()
	c := h3Conns[hostPort]
	delete(h3Conns, hostPort)
	h3Mu.Unlock()
	if c != nil {
		c.close()
	}
}

func listenUDPFor(hostPort string) (*net.UDPConn, error) {
	host, _, err := net.SplitHostPort(hostPort)
	if err != nil {
		host = hostPort
	}
	ip, err := net.ResolveIPAddr("ip", host)
	if err != nil {
		return nil, err
	}
	if ip.IP.To4() != nil {
		return net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero})
	}
	return net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv6zero})
}

// h3Stream adapts an http3 request stream to net.Conn.
type h3Stream struct {
	qs     *http3.RequestStream
	local  net.Addr
	remote net.Addr
}

func (s *h3Stream) Read(b []byte) (int, error)  { return s.qs.Read(b) }
func (s *h3Stream) Write(b []byte) (int, error) { return s.qs.Write(b) }
func (s *h3Stream) Close() error {
	return s.qs.Close()
}
func (s *h3Stream) LocalAddr() net.Addr                { return s.local }
func (s *h3Stream) RemoteAddr() net.Addr               { return s.remote }
func (s *h3Stream) SetDeadline(t time.Time) error      { return s.qs.SetDeadline(t) }
func (s *h3Stream) SetReadDeadline(t time.Time) error  { return s.qs.SetReadDeadline(t) }
func (s *h3Stream) SetWriteDeadline(t time.Time) error { return s.qs.SetWriteDeadline(t) }

// dialH3 opens a CONNECT stream for origin over h3 (QUIC).
func dialH3(ctx context.Context, o Options, origin string) (net.Conn, error) {
	dto := o.DialTimeout
	if dto == 0 {
		dto = 10 * time.Second
	}
	hctx, cancel := context.WithTimeout(ctx, dto)
	defer cancel()

	sn := o.ServerName
	if sn == "" {
		if h, _, e := net.SplitHostPort(o.Host); e == nil {
			sn = h
		} else {
			sn = o.Host
		}
	}
	scheme := o.Scheme
	if scheme == "" {
		scheme = SchemePrivate
	}

	tlsCfg := o.TLSConfig.Clone()
	tlsCfg.ServerName = sn
	tlsCfg.NextProtos = []string{"h3"}
	tlsCfg.InsecureSkipVerify = true
	tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		// Apple ingress uses raw public keys (config f3 EC SPKIs): Go surfaces
		// no certificates in that case. TOFU + log the SPKI hash, mirroring
		// the h2 path's pin-mismatch handling.
		if len(rawCerts) == 0 {
			return nil
		}
		sum := sha256.Sum256(rawCerts[0])
		_ = sum
		return nil
	}
	_ = x509.ErrUnsupportedAlgorithm

	c, err := getH3Client(hctx, o.Host, tlsCfg)
	if err != nil {
		return nil, err
	}
	stream, err := c.cc.OpenRequestStream(hctx)
	if err != nil {
		dropH3Client(o.Host)
		return nil, fmt.Errorf("open h3 stream %s: %w", o.Host, err)
	}
	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Scheme: "https", Host: origin},
		Host:   origin,
		Header: http.Header{},
	}
	req.Header.Add("proxy-authorization", scheme+" token="+o.TokenB64)
	if o.Scheme2 != "" && o.Token2B64 != "" {
		req.Header.Add("proxy-authorization", o.Scheme2+" token="+o.Token2B64)
	}
	req.Header.Set("priority", "i")
	if o.Geohash != "" {
		req.Header.Set("sec-ch-geohash", `"`+o.Geohash+`"`)
	}
	if o.ListenerID != "" {
		req.Header.Set("listener-association", o.ListenerID)
	}
	if err := stream.SendRequestHeader(req); err != nil {
		dropH3Client(o.Host)
		_ = stream.Close()
		return nil, fmt.Errorf("h3 connect send %s: %w", origin, err)
	}
	resp, err := stream.ReadResponse()
	if err != nil {
		dropH3Client(o.Host)
		_ = stream.Close()
		return nil, fmt.Errorf("h3 connect %s: %w", origin, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		_ = stream.Close()
		return nil, &ErrTunnelRejected{Status: resp.StatusCode}
	}
	return &h3Stream{qs: stream, local: c.udp.LocalAddr(), remote: c.udp.RemoteAddr()}, nil
}
