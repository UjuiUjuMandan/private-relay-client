package refresh

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestLineOnSavedLog(t *testing.T) {
	data, err := os.ReadFile("/tmp/pbcap-store.log")
	if err != nil {
		t.Skip("no saved log")
	}
	re := LineRE
	lines := 0
	matched := 0
	nilEm := 0
	reFail := 0
	var failSample string
	for _, l := range splitLines(string(data)) {
		if !strings.Contains(l, "[pb-cap] STORE|") {
			continue
		}
		lines++
		var d map[string]any
		if json.Unmarshal([]byte(l), &d) != nil {
			nilEm++
			continue
		}
		em, _ := d["eventMessage"].(string)
		if em == "" {
			nilEm++
			continue
		}
		m := re.FindStringSubmatch(em)
		if m == nil {
			reFail++
			if failSample == "" {
				failSample = em
				// try progressively shorter patterns to find where it breaks
				for _, pat := range []string{`\[pb-cap\] STORE\|`, `\[pb-cap\] STORE\|([^|]+)`, `\[pb-cap\] STORE\|([^|]+)\|(\d+)`, `\[pb-cap\] STORE\|([^|]+)\|(\d+)\|c(\d+)`, `\[pb-cap\] STORE\|([^|]+)\|(\d+)\|c(\d+)/(\d+)`, `\[pb-cap\] STORE\|([^|]+)\|(\d+)\|c(\d+)/(\d+) ?`, `\[pb-cap\] STORE\|([^|]+)\|(\d+)\|c(\d+)/(\d+) ?([0-9a-f]*)`} {
					pp := regexp.MustCompile(pat)
					ok := pp.FindStringSubmatch(em) != nil
					t.Logf("pattern %q -> %v", pat, ok)
				}
			}
			continue
		}
		matched++
	}
	t.Logf("lines=%d matched=%d nilEm=%d reFail=%d", lines, matched, nilEm, reFail)
	if failSample != "" {
		// hexdump the region right after "c001/025 "
		idx := len(failSample) - 60
		if idx < 0 {
			idx = 0
		}
		t.Logf("tail: %q", failSample[idx:])
	}
}

// Integration: Extract over a real `log show` capture (file saved earlier).
func TestExtractSavedLog(t *testing.T) {
	data, err := os.ReadFile("/tmp/pbcap-store.log")
	if err != nil {
		t.Skip("no saved log")
	}
	stores, err := Extract(string(data))
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}
	t.Logf("stores: %d", len(stores))
	for a, raw := range stores {
		t.Logf("  %s: %d bytes", a, len(raw))
	}
	if len(stores) != 9 {
		t.Fatalf("expected 9 stores, got %d", len(stores))
	}
}
