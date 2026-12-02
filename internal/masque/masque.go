package masque

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// Auth schemes observed on the wire.
const (
	SchemePrivate = "PrivateToken" // Apple PAT (ingress hop, Fastly/Akamai egress)
	SchemePrivacy = "PrivacyToken" // vendor RSABSSA token (CloudFlare egress)
)

// Options for dialing a relay.
type Options struct {
	Host       string // "host:port" of the relay edge
	ServerName string // TLS SNI; default: host part of Host
	Scheme     string // PrivateToken (default) or PrivacyToken
	TokenB64   string // b64url token, no padding
	// Two-hop (Apple ingress): second header validated by the vendor egress.
	Scheme2     string // e.g. PrivacyToken; "" = no second header
	Token2B64   string // b64url exit-vendor token
	Geohash     string // optional 4-char geohash; sent quoted
	ListenerID  string // optional listener-association UUID (chain links)
	ExtraHeader [][2]string
	DialTimeout time.Duration // default 10s
	TLSConfig   *tls.Config   // base config; SNI/ALPN set by Dial
	H3          bool          // dial over QUIC/h3 (falls back to h2 on failure)
	H3Only      bool          // no h2 fallback (Apple ingress: mask-h2 is dead)
}

// ErrTunnelRejected means the relay answered CONNECT with a non-200.
type ErrTunnelRejected struct{ Status int }

func (e *ErrTunnelRejected) Error() string {
	return fmt.Sprintf("relay rejected CONNECT: :status %d", e.Status)
}

// Stream is one established origin tunnel.
type Stream struct {
	sid       uint32
	w         *framer
	pr        *pipe
	conn      net.Conn
	closeOnce sync.Once
}

type pipe struct {
	mu    sync.Mutex
	ch    chan []byte
	ended bool
	err   error
}

func newPipe() *pipe { return &pipe{ch: make(chan []byte, 128)} }

func (p *pipe) push(b []byte, ended bool, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ended {
		return
	}
	if len(b) > 0 {
		select {
		case p.ch <- b:
		default: /* drop on overflow (caller applies backpressure via WINDOW_UPDATE only after read) */
		}
	}
	if ended || err != nil {
		p.ended = true
		p.err = err
		close(p.ch)
	}
}

func (p *pipe) Read(b []byte) (int, error) {
	d, ok := <-p.ch
	if !ok {
		if p.err != nil {
			return 0, p.err
		}
		return 0, io.EOF
	}
	n := copy(b, d)
	if n < len(d) {
		p.mu.Lock()
		select {
		case p.ch <- d[n:]:
		default:
		}
		p.mu.Unlock()
	}
	return n, nil
}

type framer struct {
	mu sync.Mutex
	c  net.Conn
}

func (f *framer) writeFrame(typ byte, flags byte, sid uint32, payload []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	hdr := make([]byte, 9)
	hdr[0] = byte(len(payload) >> 16)
	hdr[1] = byte(len(payload) >> 8)
	hdr[2] = byte(len(payload))
	hdr[3] = typ
	hdr[4] = flags
	binary.BigEndian.PutUint32(hdr[5:9], sid&0x7fffffff)
	if _, err := f.c.Write(append(hdr, payload...)); err != nil {
		return err
	}
	return nil
}

// Dial connects to the relay and establishes a CONNECT tunnel to origin ("host:port").
func Dial(ctx context.Context, o Options, origin string) (net.Conn, error) {
	dto := o.DialTimeout
	if dto == 0 {
		dto = 10 * time.Second
	}
	sn := o.ServerName
	if sn == "" {
		if h, _, err := net.SplitHostPort(o.Host); err == nil {
			sn = h
		} else {
			sn = o.Host
		}
	}
	scheme := o.Scheme
	if scheme == "" {
		scheme = SchemePrivate
	}

	if o.H3 {
		c, err := dialH3(ctx, o, origin)
		if err == nil {
			return c, nil
		}
		if o.H3Only {
			return nil, err
		}
		// fall back to the h2 path below (usque does the same on retryable
		// h3 failures); the error is visible via the caller's verbose dial log
	}
	var d net.Dialer
	nd, err := d.DialContext(ctx, "tcp", o.Host)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", o.Host, err)
	}
	tlsCfg := o.TLSConfig.Clone()
	tlsCfg.ServerName = sn
	tlsCfg.NextProtos = []string{"h2"}
	tc := tls.Client(nd, tlsCfg)
	hctx, hcancel := context.WithTimeout(ctx, dto)
	defer hcancel()
	if err := tc.HandshakeContext(hctx); err != nil {
		nd.Close()
		return nil, fmt.Errorf("tls %s: %w", o.Host, err)
	}
	if alpn := tc.ConnectionState().NegotiatedProtocol; alpn != "h2" {
		nd.Close()
		return nil, fmt.Errorf("relay %s negotiated %q, want h2", o.Host, alpn)
	}

	s := &Stream{conn: tc, w: &framer{c: tc}, pr: newPipe()}

	if _, err := tc.Write([]byte(http2.ClientPreface)); err != nil {
		tc.Close()
		return nil, err
	}
	// SETTINGS: enable CONNECT protocol (0x8=1) + sane flow control, matching
	// the working probe (h2 lib defaults).
	settings := make([]byte, 0, 36)
	addSetting := func(id uint16, val uint32) {
		settings = append(settings, byte(id>>8), byte(id))
		settings = append(settings, byte(val>>24), byte(val>>16), byte(val>>8), byte(val))
	}
	addSetting(0x8, 1)        // ENABLE_CONNECT_PROTOCOL
	addSetting(0x3, 100)      // MAX_CONCURRENT_STREAMS
	addSetting(0x4, 0x100000) // INITIAL_WINDOW_SIZE (1 MiB)
	addSetting(0x5, 0x4000)   // MAX_FRAME_SIZE (16 KiB, spec default)
	if err := s.w.writeFrame(0x4, 0, 0, settings); err != nil {
		tc.Close()
		return nil, err
	}
	// connection-level WINDOW_UPDATE (window grew by 1 MiB - 65535)
	inc := make([]byte, 4)
	binary.BigEndian.PutUint32(inc, 0x100000-65535)
	if err := s.w.writeFrame(0x8, 0, 0, inc); err != nil {
		tc.Close()
		return nil, err
	}

	// Each Dial is its own h2 connection; client streams are odd, start at 1.
	s.sid = 1

	authTok := scheme + " token=" + o.TokenB64
	fields := []hpack.HeaderField{
		{Name: ":method", Value: "CONNECT"},
		{Name: ":authority", Value: origin},
		{Name: "priority", Value: "i"},
		{Name: "proxy-authorization", Value: authTok},
	}
	if o.Scheme2 != "" && o.Token2B64 != "" {
		fields = append(fields, hpack.HeaderField{Name: "proxy-authorization", Value: o.Scheme2 + " token=" + o.Token2B64})
	}
	if o.Geohash != "" {
		fields = append(fields, hpack.HeaderField{Name: "sec-ch-geohash", Value: `"` + o.Geohash + `"`})
	}
	if o.ListenerID != "" {
		fields = append(fields, hpack.HeaderField{Name: "listener-association", Value: o.ListenerID})
	}
	for _, h := range o.ExtraHeader {
		fields = append(fields, hpack.HeaderField{Name: h[0], Value: h[1]})
	}
	if err := s.sendHeaders(s.sid, fields, false); err != nil {
		tc.Close()
		return nil, err
	}

	if err := s.awaitResponse(ctx); err != nil {
		tc.Close()
		return nil, err
	}
	go s.readLoop()
	return s, nil
}

// sendHeaders writes a HEADERS frame with a fresh hpack encoder (no dynamic table
// reuse across streams; relays accepted full literal encoding in probes).
func (s *Stream) sendHeaders(sid uint32, fields []hpack.HeaderField, endStream bool) error {
	var block []byte
	enc := hpack.NewEncoder(&blockWriter{&block})
	for _, f := range fields {
		if err := enc.WriteField(f); err != nil {
			return err
		}
	}
	flags := byte(0x4) // END_HEADERS
	if endStream {
		flags |= 0x1
	}
	return s.w.writeFrame(0x1, flags, sid, block)
}

type blockWriter struct{ b *[]byte }

func (w *blockWriter) Write(p []byte) (int, error) { *w.b = append(*w.b, p...); return len(p), nil }

// awaitResponse reads frames until the first HEADERS for our stream (or error).
func (s *Stream) awaitResponse(ctx context.Context) error {
	dec := hpack.NewDecoder(4096, nil)
	buf := make([]byte, 9)
	deadline := time.Now().Add(15 * time.Second)
	for {
		if time.Now().After(deadline) {
			return errors.New("timeout waiting for CONNECT response")
		}
		if err := readFull(s.conn, buf); err != nil {
			return fmt.Errorf("read frame: %w", err)
		}
		length := int(buf[0])<<16 | int(buf[1])<<8 | int(buf[2])
		typ := buf[3]
		sid := binary.BigEndian.Uint32(buf[5:9]) & 0x7fffffff
		payload := make([]byte, length)
		if err := readFull(s.conn, payload); err != nil {
			return fmt.Errorf("read payload: %w", err)
		}
		switch typ {
		case 0x1: // HEADERS
			if sid != s.sid {
				continue
			}
			hf, err := dec.DecodeFull(payload)
			if err != nil {
				return fmt.Errorf("hpack: %w", err)
			}
			status := 0
			for _, h := range hf {
				if h.Name == ":status" {
					status, _ = strconv.Atoi(h.Value)
				}
			}
			if status == 200 {
				return nil
			}
			return &ErrTunnelRejected{Status: status}
		case 0x3: // RST_STREAM
			return fmt.Errorf("stream reset during handshake: code %d", binary.BigEndian.Uint32(payload))
		case 0x7: // GOAWAY
			return fmt.Errorf("goaway during handshake: %x", payload)
		}
	}
}

// readLoop pumps DATA/WINDOW_UPDATE/etc after the handshake.
func (s *Stream) readLoop() {
	dec := hpack.NewDecoder(4096, nil)
	buf := make([]byte, 9)
	for {
		if err := readFull(s.conn, buf); err != nil {
			s.pr.push(nil, true, err)
			return
		}
		length := int(buf[0])<<16 | int(buf[1])<<8 | int(buf[2])
		typ := buf[3]
		flags := buf[4]
		sid := binary.BigEndian.Uint32(buf[5:9]) & 0x7fffffff
		var payload []byte
		if length > 0 {
			payload = make([]byte, length)
			if err := readFull(s.conn, payload); err != nil {
				s.pr.push(nil, true, err)
				return
			}
		}
		switch typ {
		case 0x0: // DATA
			ended := flags&0x1 != 0
			s.pr.push(payload, ended, nil)
			// window update to keep flow control open
			if length > 0 {
				wu := make([]byte, 4)
				binary.BigEndian.PutUint32(wu, uint32(length))
				_ = s.w.writeFrame(0x8, 0, sid, wu)
			}
		case 0x1: // HEADERS (trailers)
			if _, err := dec.DecodeFull(payload); err != nil { /* ignore */
			}
			if flags&0x1 != 0 {
				s.pr.push(nil, true, nil)
				return
			}
		case 0x3: // RST_STREAM
			code := 0
			if len(payload) >= 4 {
				code = int(binary.BigEndian.Uint32(payload))
			}
			s.pr.push(nil, true, fmt.Errorf("stream reset: code %d", code))
			return
		case 0x7: // GOAWAY
			s.pr.push(nil, true, fmt.Errorf("goaway: %x", payload))
			return
		case 0x6: // PING → ack
			_ = s.w.writeFrame(0x6, 0x1, 0, payload)
		case 0x4: // SETTINGS → ack if not ack
			if flags&0x1 == 0 {
				_ = s.w.writeFrame(0x4, 0x1, 0, nil)
			}
		}
	}
}

func readFull(c net.Conn, b []byte) error {
	_, err := io.ReadFull(c, b)
	return err
}

// Read implements io.Reader over the tunnel data.
func (s *Stream) Read(b []byte) (int, error) { return s.pr.Read(b) }

// Write sends DATA frames on the tunnel.
func (s *Stream) Write(b []byte) (int, error) {
	total := len(b)
	for len(b) > 0 {
		chunk := b
		if len(chunk) > 16384 {
			chunk = chunk[:16384]
		}
		if err := s.w.writeFrame(0x0, 0, s.sid, chunk); err != nil {
			return total - len(b), err
		}
		b = b[len(chunk):]
	}
	return total, nil
}

// CloseWrite sends END_STREAM (half-close, like FIN).
func (s *Stream) CloseWrite() error {
	return s.w.writeFrame(0x0, 0x1, s.sid, nil)
}

// Close resets the stream and tears down the TLS connection.
func (s *Stream) Close() error {
	var err error
	s.closeOnce.Do(func() {
		rst := make([]byte, 4)
		binary.BigEndian.PutUint32(rst, 8) // CANCEL
		_ = s.w.writeFrame(0x3, 0, s.sid, rst)
		err = s.conn.Close()
	})
	return err
}

// LocalAddr/RemoteAddr satisfy net.Conn partially for helpers.
func (s *Stream) LocalAddr() net.Addr                { return s.conn.LocalAddr() }
func (s *Stream) RemoteAddr() net.Addr               { return s.conn.RemoteAddr() }
func (s *Stream) SetDeadline(t time.Time) error      { return s.conn.SetDeadline(t) }
func (s *Stream) SetReadDeadline(t time.Time) error  { return s.conn.SetReadDeadline(t) }
func (s *Stream) SetWriteDeadline(t time.Time) error { return s.conn.SetWriteDeadline(t) }
