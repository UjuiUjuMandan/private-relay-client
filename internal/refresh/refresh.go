// Package refresh keeps relayd's token bundle current without any external
// job: the policyblock dylib inside networkserviceproxy dumps the decrypted
// ProxyToken stores into the unified log after every activation; we re-read
// that log, rebuild the bundle and hot-swap the relay pool.
package refresh

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// LineRE matches one store-dump chunk:
// [pb-cap] STORE|<acct>|<total>|c<NNN>/<MMM> <hex>
var LineRE = regexp.MustCompile(`\[pb-cap\] STORE\|([^|]+)\|(\d+)\|c(\d+)/(\d+) ?([0-9a-f]*)`)

// Extract reassembles the newest complete store per account from the log.
// A dump may repeat for the same account (every activation re-dumps it);
// c001 always starts a fresh accumulator and the LAST complete store wins.
// logLines: raw output of `log show --predicate …` (default style); each
// line is JSON — parse it so "\/" escapes in the message don't break the
// chunk regex.
func Extract(logLines string) (map[string][]byte, error) {
	type acc struct {
		buf       string
		cur       int
		total     int
		wantBytes int
	}
	streams := map[string]*acc{}
	var order []string
	seenAcct := map[string]bool{}
	for _, line := range splitLines(logLines) {
		if !strings.Contains(line, "[pb-cap] STORE|") {
			continue
		}
		// Works with both log styles: default style carries the message
		// inline; ndjson wraps it in eventMessage (JSON-escaped).
		em := line
		if strings.Contains(line, `"eventMessage"`) {
			var d map[string]any
			if err := json.Unmarshal([]byte(line), &d); err != nil {
				continue
			}
			em, _ = d["eventMessage"].(string)
		}
		m := LineRE.FindStringSubmatch(em)
		if m == nil {
			continue
		}
		acct := m[1]
		wantBytes, chunks := atoi(m[2]), atoi(m[4])
		c := atoi(m[3])
		hexv := m[5]
		if c == 1 {
			if !seenAcct[acct] {
				seenAcct[acct] = true
				order = append(order, acct)
			}
			streams[acct] = &acc{buf: hexv, cur: 1, total: chunks, wantBytes: wantBytes}
			continue
		}
		a := streams[acct]
		if a == nil || c != a.cur+1 {
			continue // gap: partial/dropped chunk — wait for the next dump
		}
		a.buf += hexv
		a.cur = c
	}
	out := map[string][]byte{}
	for _, acct := range order {
		a := streams[acct]
		if a == nil || a.cur != a.total || a.total == 0 {
			continue
		}
		raw, err := hex.DecodeString(a.buf)
		if err != nil {
			continue
		}
		if a.wantBytes > 0 && len(raw) != a.wantBytes {
			continue
		}
		out[acct] = raw // latest complete dump wins
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no complete STORE dumps in log window")
	}
	return out, nil
}

func splitLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return n
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// tokenLen is the blob length filter: 321 RSABSSA, 354 Apple PAT, 162 legacy PAT.
func tokenLen(n int) bool { return n == 321 || n == 354 || n == 162 }

// StoreBlobs walks the plist XML of one store and returns unique token blobs.
func StoreBlobs(plistXML string) [][]byte {
	re := regexp.MustCompile(`(?s)<data>\s*([A-Za-z0-9+/=\s]+?)\s*</data>`)
	ms := re.FindAllStringSubmatch(plistXML, -1)
	uniq := map[string][]byte{}
	var order [][]byte
	for _, m := range ms {
		clean := stripSpace(m[1])
		raw, err := base64.StdEncoding.DecodeString(clean)
		if err != nil || !tokenLen(len(raw)) {
			continue
		}
		if _, ok := uniq[string(raw)]; !ok {
			uniq[string(raw)] = raw
			order = append(order, raw)
		}
	}
	return order
}

func stripSpace(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\n' || c == '\t' || c == ' ' || c == '\r' {
			continue
		}
		out = append(out, c)
	}
	return string(out)
}

func plutilXML(raw []byte) (string, error) {
	tmp, err := os.MkdirTemp("", "relayd-store")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	path := filepath.Join(tmp, "store.plist")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return "", err
	}
	cmd := exec.Command("/usr/bin/plutil", "-convert", "xml1", "-o", "-", path)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("plutil: %v: %s", err, stderr.String()[:min(200, len(stderr.String()))])
	}
	if stdout.Len() == 0 {
		return "", fmt.Errorf("plutil produced no output for %d bytes", len(raw))
	}
	return stdout.String(), nil
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// Bundle builds the v1 bundle document from decoded stores.
func Bundle(stores map[string][]byte, expAppleEpoch int64) []byte {
	type group struct {
		Blobs         []string `json:"blobs"`
		ExpAppleEpoch int64    `json:"exp_apple_epoch"`
	}
	type store struct {
		Service string  `json:"svce"`
		Account string  `json:"acct"`
		Label   string  `json:"label"`
		Tokens  []group `json:"tokens"`
	}
	var accs []string
	for a := range stores {
		accs = append(accs, a)
	}
	sort.Strings(accs)
	slist := []store{}
	for _, a := range accs {
		xmlStr, err := plutilXML(stores[a])
		if err != nil {
			continue
		}
		blobs := StoreBlobs(xmlStr)
		if len(blobs) == 0 {
			continue
		}
		b64 := make([]string, len(blobs))
		for i, b := range blobs {
			b64[i] = base64.RawURLEncoding.EncodeToString(b)
		}
		slist = append(slist, store{
			Service: "com.apple.mobileactivationd", Account: a, Label: a,
			Tokens: []group{{Blobs: b64, ExpAppleEpoch: expAppleEpoch}},
		})
	}
	bun := map[string]any{
		"version":  1,
		"exported": time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		"stores":   slist,
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", " ")
	_ = enc.Encode(bun)
	return buf.Bytes()
}

// LogShow runs the unified-log query for the store dumps.
func LogShow(since time.Time) (string, error) {
	// NOTE: the default style renders the %{public}s hex and even the %s tag
	// visibly; --style ndjson redacts the tag to <private> and breaks parsing.
	cmd := exec.Command("/usr/bin/log", "show",
		"--start", since.Format("2006-01-02 15:04:05"),
		"--predicate", `process == "networkserviceproxy"`)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return "", err
	}
	return stdout.String(), nil
}

// ParseExpAppleEpoch converts a unix timestamp to the Apple epoch used in bundles.
func ParseExpAppleEpoch(unix int64) int64 { return unix - 978307200 }
