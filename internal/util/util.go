package util

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Equationzhao/g/internal/global"
)

func RemoveSep(s string) string {
	return strings.TrimRight(s, string(filepath.Separator))
}

var escapeReplacer = strings.NewReplacer(escapeReplacerPairs()...)

func escapeReplacerPairs() []string {
	pairs := []string{
		"\t", reverseColor(`\t`),
		"\r", reverseColor(`\r`),
		"\n", reverseColor(`\n`),
		"\a", reverseColor(`\a`),
		"\b", reverseColor(`\b`),
		"\f", reverseColor(`\f`),
		"\v", reverseColor(`\v`),
		"\x1b", reverseColor(`\e`),
		"'", reverseColor(`\'`),
		"\"", reverseColor(`\"`),
		"\\", reverseColor(`\\`),
		"\x7f", reverseColor(`\x7f`),
	}
	// Remaining C0 control bytes (0x00-0x1f) not covered above.
	for b := 0; b < 0x20; b++ {
		switch byte(b) {
		case '\t', '\r', '\n', '\a', '\b', '\f', '\v', '\x1b':
			continue
		}
		pairs = append(pairs, string([]byte{byte(b)}), reverseColor(fmt.Sprintf(`\x%02x`, b)))
	}
	return pairs
}

func reverseColor(s string) string {
	return global.Reverse + s + global.ReverseDone
}

// Escape renders control bytes and quoting metacharacters as visible,
// reverse-video escape sequences so that attacker-controlled filenames
// cannot inject terminal control sequences when printed.
//
// * Tab is escaped as `\t`.
// * Carriage return is escaped as `\r`.
// * Line feed is escaped as `\n`.
// * Bell, backspace, form feed, vertical tab are escaped as `\a`, `\b`, `\f`, `\v`.
// * ESC is escaped as `\e`.
// * Other C0 control bytes and DEL are escaped as `\xNN`.
// * Single quote is escaped as `\'`.
// * Double quote is escaped as `\"`.
// * Backslash is escaped as `\\`.
func Escape(a string) string {
	return escapeReplacer.Replace(a)
}

// sanitizeHyperlinkURI percent-encodes bytes that would break out of, or
// be executed by, an OSC 8 hyperlink URI. This prevents a filename
// containing ESC, BEL, or the ST terminator (ESC \) from injecting
// arbitrary terminal control sequences or truncating the click target
// into a misleading URI.
func sanitizeHyperlinkURI(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f || c == '%' {
			fmt.Fprintf(&b, "%%%02X", c)
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// sanitizeHyperlinkLabel replaces bytes in the OSC 8 label that a
// terminal would otherwise interpret as control sequences. Callers
// frequently pass label text that has already been styled with SGR
// color codes, so ESC followed by '[' (CSI) is preserved. Any other
// ESC, BEL, or ST-terminator sequence embedded in the label is
// rendered visibly.
func sanitizeHyperlinkLabel(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			// SGR/CSI color sequence emitted by the renderer itself.
			b.WriteByte(c)
			continue
		}
		switch {
		case c == 0x1b:
			b.WriteString(reverseColor(`\e`))
		case c == 0x07:
			b.WriteString(reverseColor(`\a`))
		case c < 0x20:
			switch c {
			case '\t':
				b.WriteString(reverseColor(`\t`))
			case '\r':
				b.WriteString(reverseColor(`\r`))
			case '\n':
				b.WriteString(reverseColor(`\n`))
			case '\b':
				b.WriteString(reverseColor(`\b`))
			case '\f':
				b.WriteString(reverseColor(`\f`))
			case '\v':
				b.WriteString(reverseColor(`\v`))
			default:
				fmt.Fprintf(&b, "%s\\x%02x%s", global.Reverse, c, global.ReverseDone)
			}
		case c == 0x7f:
			b.WriteString(reverseColor(`\x7f`))
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// MakeLink renders an OSC 8 terminal hyperlink with both the URI and
// label sanitized so that attacker-controlled bytes (typically from a
// filename) cannot escape the hyperlink envelope and inject arbitrary
// terminal control sequences.
func MakeLink(abs, name string) string {
	return fmt.Sprintf("\033]8;;%s\033\\%s\033]8;;\033\\",
		sanitizeHyperlinkURI(abs), sanitizeHyperlinkLabel(name))
}

// SplitNumberAndUnit splits a string like
// "10bit" to 10 and "bit"
//
//	"12.3ml" to 12.4 and "ml"
//
// "-1,234,213kg" to -1234213 and "kg"
func SplitNumberAndUnit(input string) (float64, string) {
	var number float64
	var unit string

	// Find the index of the first non-digit character
	i := 0
	for i < len(input) && (input[i] >= '0' && input[i] <= '9' || input[i] == '.' || input[i] == '-' || input[i] == ',') {
		i++
	}

	// Parse the number part
	numberPart := input[:i]
	number, _ = strconv.ParseFloat(strings.ReplaceAll(numberPart, ",", ""), 64)

	// Extract the unit part
	unit = input[i:]

	return number, unit
}
