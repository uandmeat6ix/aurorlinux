package report

import (
	"bytes"
	"strings"
	"testing"
	"unicode/utf8"
)

// Lynis' Display(): text padded so the result bracket "[" lands on column 62 (0-based).
func TestDisplayAlignment(t *testing.T) {
	var b bytes.Buffer
	o := LynisOptions{}
	o.Display(&b, 2, "- Checking running SSH daemon", "OK", "")
	o.Display(&b, 4, "- Opción OpenSSH: PermitRootLogin", "SUGERENCIA", "")
	for _, l := range strings.Split(strings.TrimRight(b.String(), "\n"), "\n") {
		i := strings.Index(l, "[ ")
		if col := utf8.RuneCountInString(l[:i]); col != 62 {
			t.Errorf("bracket at column %d, want 62: %q", col, l)
		}
	}
	b.Reset()
	LynisOptions{Cron: true}.Display(&b, 2, "- Detecting OS...", "DONE", "")
	if got := b.String(); got != "- Detecting OS... [ DONE ]\n" {
		t.Errorf("cron format: %q", got)
	}
}

// Lynis' hardening bar: 20 cells, index*20/100 '#', minimum one.
func TestHPGraph(t *testing.T) {
	o := LynisOptions{}
	cases := map[int]string{
		57:  "[###########         ]",
		0:   "[#                   ]",
		100: "[####################]",
	}
	for score, want := range cases {
		if got := o.hpGraph(score); got != want {
			t.Errorf("hpGraph(%d) = %q, want %q", score, got, want)
		}
	}
}
