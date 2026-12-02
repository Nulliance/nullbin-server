package server

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestValidateMOTD(t *testing.T) {
	for _, ok := range []string{"", "Maintenance on Friday, 10:00 UTC.", "Hallo, Größe ✓ 日本語 🙂", "<b>stays text</b>", strings.Repeat("a", MaxMOTDRunes)} {
		if err := ValidateMOTD(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{
		" leading", "trailing ", "two\nlines", "tab\there", "bell\a",
		"rtl\u202eoverride", "isolate\u2066x", "zero\u200bwidth", "joiner\u200dx", "soft\u00adhyphen",
		"line\u2028separator", "bom\ufeffx", "filler\u3164x", "selector\ufe0fx", "tag\U000E0041x",
		"private\ue000use", "braille\u2800blank", "bad\xffutf8", strings.Repeat("a", MaxMOTDRunes+1),
	} {
		if ValidateMOTD(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestMOTDEndpoint(t *testing.T) {
	for _, apiOnly := range []bool{false, true} {
		for _, motd := range []string{"", "Back up your links: <b>this</b> is text."} {
			e := newEnv(t, func(c *Config) {
				c.MOTD = motd
				if apiOnly {
					c.APIOnly, c.Assets = true, nil
				}
			})
			resp, body := e.do(t, "GET", "/api/v1/motd", nil, nil)
			if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/json" {
				t.Fatalf("status %d, type %q", resp.StatusCode, resp.Header.Get("Content-Type"))
			}
			checkSecurityHeaders(t, "motd", resp.Header, false)
			var got map[string]string
			if err := json.Unmarshal(body, &got); err != nil || len(got) != 1 || got["motd"] != motd {
				t.Fatalf("body %s", body)
			}
			// Markup leaves the server JSON-escaped, never as raw HTML.
			if strings.Contains(string(body), "<b>") {
				t.Fatalf("unescaped markup: %s", body)
			}
		}
	}
}

func TestInvalidMOTDRefusedAtStartup(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("an invalid message of the day was accepted")
		}
	}()
	New(Config{MOTD: "a\u202eb"})
}
