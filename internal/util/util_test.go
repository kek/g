package util

import (
	"strings"
	"testing"
)

func TestSplitNumberAndUnit(t *testing.T) {
	type args struct {
		s string
	}
	tests := []struct {
		name  string
		args  args
		want  float64
		want1 string
	}{
		{
			name: "123bit",
			args: args{
				s: "123bit",
			},
			want:  123,
			want1: "bit",
		},
		{
			name: "123",
			args: args{
				s: "123",
			},
			want:  123,
			want1: "",
		},
		{
			name: "1,234.321bit",
			args: args{
				s: "1,234.321bit",
			},
			want:  1234.321,
			want1: "bit",
		},
		{
			name: "-1,234.321bit",
			args: args{
				s: "-1,234.321bit",
			},
			want:  -1234.321,
			want1: "bit",
		},
		{
			name: "bit",
			args: args{
				s: "bit",
			},
			want:  0,
			want1: "bit",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, got1 := SplitNumberAndUnit(tt.args.s)
			if got != tt.want {
				t.Errorf("SplitNumberAndUnit() got = %v, want %v", got, tt.want)
			}
			if got1 != tt.want1 {
				t.Errorf("SplitNumberAndUnit() got1 = %v, want %v", got1, tt.want1)
			}
		})
	}
}

func TestMakeLink(t *testing.T) {
	link := MakeLink("abs", "name")
	if link != "\033]8;;abs\033\\name\033]8;;\033\\" {
		t.Errorf("MakeLink failed: %q", link)
	}
}

// TestMakeLinkSanitization verifies that control bytes in either the URI
// or the label cannot escape the OSC 8 envelope. A filename containing
// ESC, BEL, or the ST terminator must not be interpolated raw.
func TestMakeLinkSanitization(t *testing.T) {
	tests := []struct {
		name    string
		abs     string
		label   string
		forbid  []string // substrings that must NOT appear anywhere in the output
	}{
		{
			name:   "ESC in URI is percent-encoded",
			abs:    "file:///tmp/innocent\x1b]0;PWNED\x07.txt",
			label:  "innocent.txt",
			forbid: []string{"\x1b]0;", "\x07"},
		},
		{
			name:   "ST terminator in URI cannot close the hyperlink early",
			abs:    "file:///tmp/a\x1b\\evil",
			label:  "label",
			forbid: []string{"\x1b\\evil"},
		},
		{
			name:   "BEL in label is rendered visibly",
			abs:    "file:///tmp/x",
			label:  "innocent\x1b]0;PWNED\x07.txt",
			forbid: []string{"\x1b]0;", "\x07"},
		},
		{
			name:   "DEL byte in URI is percent-encoded",
			abs:    "file:///tmp/a\x7fb",
			label:  "label",
			forbid: []string{"\x7f"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := MakeLink(tt.abs, tt.label)
			// Strip the well-known envelope bytes before checking.
			// The envelope itself contains ESC \ as ST; we only care
			// about whether attacker bytes from the inputs survived.
			for _, bad := range tt.forbid {
				if strings.Contains(got, bad) {
					t.Errorf("MakeLink(%q, %q) = %q; must not contain %q",
						tt.abs, tt.label, got, bad)
				}
			}
		})
	}
}

func TestSanitizeHyperlinkURI(t *testing.T) {
	if got := sanitizeHyperlinkURI("abc"); got != "abc" {
		t.Errorf("plain passthrough: got %q", got)
	}
	if got := sanitizeHyperlinkURI("a\x1bb"); got != "a%1Bb" {
		t.Errorf("ESC encoding: got %q", got)
	}
	if got := sanitizeHyperlinkURI("50%"); got != "50%25" {
		t.Errorf("percent escaping: got %q", got)
	}
	if got := sanitizeHyperlinkURI("a\x07b\nc"); got != "a%07b%0Ac" {
		t.Errorf("bell+newline encoding: got %q", got)
	}
}

func TestRemoveSep(t *testing.T) {
	sep := RemoveSep("a/b/c")
	if sep != "a/b/c" {
		t.Errorf("RemoveSep failed")
	}
	sep = RemoveSep("a/b/c/")
	if sep != "a/b/c" {
		t.Errorf("RemoveSep failed")
	}
}

func TestEscape(t *testing.T) {
	type args struct {
		a string
	}
	tests := []struct {
		name string
		args args
		want string
	}{
		{
			name: "tab",
			args: args{
				a: "\t",
			},
			want: "\x1b[7m\\t\x1b[27m",
		},
		{
			name: "carriage return",
			args: args{
				a: "\r",
			},
			want: "\x1b[7m\\r\x1b[27m",
		},
		{
			name: "line feed",
			args: args{
				a: "\n",
			},
			want: "\x1b[7m\\n\x1b[27m",
		},
		{
			name: "double quote",
			args: args{
				a: "\"",
			},
			want: "\x1b[7m\\\"\x1b[27m",
		},
		{
			name: "backslash",
			args: args{
				a: "\\",
			},
			want: "\x1b[7m\\\\\x1b[27m",
		},
		{
			name: "single quote",
			args: args{
				a: "'",
			},
			want: "\x1b[7m\\'\x1b[27m",
		},
		{
			name: "escape",
			args: args{
				a: "\x1b",
			},
			want: "\x1b[7m\\e\x1b[27m",
		},
		{
			name: "bell",
			args: args{
				a: "\x07",
			},
			want: "\x1b[7m\\a\x1b[27m",
		},
		{
			name: "normal",
			args: args{
				a: "normal",
			},
			want: "normal",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Escape(tt.args.a); got != tt.want {
				t.Errorf("Escape() = %v, want %v", got, tt.want)
			}
		})
	}
}
