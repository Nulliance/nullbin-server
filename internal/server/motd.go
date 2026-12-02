package server

import (
	"errors"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxMOTDRunes bounds the message of the day an operator can set.
const MaxMOTDRunes = 500

// ValidateMOTD accepts the operator's message of the day: one line of
// visible text, at most MaxMOTDRunes characters, without leading or trailing
// spaces. It is shown to visitors as plain text, never as HTML, so markup
// stays literal; control and format characters (direction overrides,
// zero-width characters, line breaks) are refused because they can make
// the message look different from what it holds. Empty means none.
func ValidateMOTD(v string) error {
	if v == "" {
		return nil
	}
	if !utf8.ValidString(v) {
		return errors.New("must be valid UTF-8")
	}
	if utf8.RuneCountInString(v) > MaxMOTDRunes {
		return errors.New("must be at most 500 characters")
	}
	if strings.TrimSpace(v) != v {
		return errors.New("must not start or end with spaces")
	}
	for _, r := range v {
		// IsPrint allows letters, marks, numbers, punctuation, symbols and
		// the ASCII space only.
		if !unicode.IsPrint(r) || unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) || unicode.Is(unicode.Variation_Selector, r) || r == 0x2800 { // 0x2800: the blank Braille pattern
			return errors.New("must be one line of visible text, without control, format or invisible characters")
		}
	}
	return nil
}

// handleMOTD sends the operator's message of the day ("" when none), for
// the website to show as plain text on every page.
func (s *Server) handleMOTD(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"motd": s.cfg.MOTD})
}
