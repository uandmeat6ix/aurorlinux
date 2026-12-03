package report

import (
	"strings"
	"testing"

	"aurorlinux/internal/engine"
)

func TestWriteAI(t *testing.T) {
	r := &Report{Tool: "AurorLinux", Version: "x", Score: 61, Grade: "D",
		Host: Host{Hostname: "kali", OS: "Kali GNU/Linux Rolling", User: "kali", UID: 1000},
		Findings: []engine.Finding{
			{ID: "SSH-001", Title: "Root login", Severity: "high", Status: engine.Fail,
				Evidence: []string{"/home/kali/.ssh/config: PermitRootLogin yes", "kali-rolling"},
				Script:   "set_sshd PermitRootLogin no"},
			{ID: "WEB-001", Title: "nginx", Status: engine.Skip, Reason: "not applicable"},
		}}
	var b strings.Builder
	if err := WriteAI(&b, r, AIOptions{}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"SSH-001", "set_sshd PermitRootLogin no", "WEB-001", "61/100"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	b.Reset()
	_ = WriteAI(&b, r, AIOptions{Anonymize: true})
	out = b.String()
	if !strings.Contains(out, "/home/USER/.ssh") || !strings.Contains(out, "Kali GNU/Linux") || !strings.Contains(out, "kali-rolling") {
		t.Errorf("anonymize must replace whole words only:\n%s", out)
	}
}
