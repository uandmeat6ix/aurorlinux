package engine

import (
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"aurorlinux/checks"
	"aurorlinux/internal/facts"
)

func TestEmbeddedCatalogIsValid(t *testing.T) {
	cs, err := LoadFS(checks.FS)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(cs); err != nil {
		t.Fatal(err)
	}
	for _, c := range cs {
		if c.Title["es"] == "" {
			t.Errorf("%s: missing Spanish title", c.ID)
		}
		if len(c.Compliance) == 0 {
			t.Errorf("%s: no compliance mapping", c.ID)
		}
		// Every check must ship its own documentation reference(s), not only derived links.
		if len(c.References) == 0 {
			t.Errorf("%s: no references", c.ID)
		}
		for _, r := range c.References {
			if !strings.HasPrefix(r.URL, "https://") || r.Title == "" {
				t.Errorf("%s: reference needs https URL and title: %+v", c.ID, r)
			}
		}
		for _, r := range AllReferences(c) {
			if r.URL == "" {
				t.Errorf("%s: could not derive URL for %q", c.ID, r.Title)
			}
		}
	}
}

func TestDerivedURLs(t *testing.T) {
	cases := map[string]string{
		MitreURL("T1548.001"):       "https://attack.mitre.org/techniques/T1548/001/",
		MitreURL("T1110"):           "https://attack.mitre.org/techniques/T1110/",
		NIST80053URL("AC-6(2)"):     "https://csf.tools/reference/nist-sp-800-53/r5/ac/ac-6/ac-6-2/",
		NIST80053URL("SC-7"):        "https://csf.tools/reference/nist-sp-800-53/r5/sc/sc-7/",
		CSFURL("PR.AA-05"):          "https://csf.tools/reference/nist-cybersecurity-framework/v2-0/pr/pr-aa/pr-aa-05/",
		MitreURL("not-a-technique"): "",
	}
	for got, want := range cases {
		if got != want {
			t.Errorf("got %q want %q", got, want)
		}
	}
}

func TestEvaluate(t *testing.T) {
	r := func(v ...string) facts.Result { return facts.Result{Found: len(v) > 0, Values: v} }
	cases := []struct {
		name string
		a    Assert
		res  facts.Result
		want Status
	}{
		{"equals ok", Assert{Op: "equals", Value: "no"}, r("NO"), Pass},
		{"equals fail", Assert{Op: "equals", Value: "no"}, r("yes"), Fail},
		{"missing default skip", Assert{Op: "equals", Value: "no"}, r(), Skip},
		{"missing fail", Assert{Op: "equals", Value: "no", Missing: "fail"}, r(), Fail},
		{"lte duration", Assert{Op: "lte", Value: "60"}, r("2m"), Fail},
		{"lte ok", Assert{Op: "lte", Value: "4"}, r("3"), Pass},
		{"mode ok", Assert{Op: "mode_max", Value: "0644"}, r("0640"), Pass},
		{"mode fail", Assert{Op: "mode_max", Value: "0644"}, r("0666"), Fail},
		{"empty ok", Assert{Op: "empty"}, r(), Pass},
		{"empty fail", Assert{Op: "empty"}, r("/usr/bin/find"), Fail},
		{"none_match fail", Assert{Op: "none_match", Value: `^ALL:(21|23)$`}, r("LOCAL:23", "ALL:23"), Fail},
		{"none_match ok", Assert{Op: "none_match", Value: `^ALL:(21|23)$`}, r("LOCAL:23", "ALL:22"), Pass},
		{"in", Assert{Op: "in", Values: []string{"no", "prohibit-password"}}, r("prohibit-password"), Pass},
	}
	for _, c := range cases {
		if got, _ := Evaluate(c.a, c.res); got != c.want {
			t.Errorf("%s: got %s want %s", c.name, got, c.want)
		}
	}
}

// Patterns of the Lynis-coverage checks against real-world config snippets.
func TestCheckPatterns(t *testing.T) {
	cs, err := LoadFS(checks.FS)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]Check{}
	for _, c := range cs {
		byID[c.ID] = c
	}
	match := func(id, text string) bool {
		re := regexp.MustCompile("(?m)" + byID[id].Source.Pattern)
		return re.MatchString(text)
	}
	cases := []struct {
		id, text string
		want     bool
	}{
		{"WEB-002", "    ssl_protocols TLSv1.2 TLSv1.3;", false},
		{"WEB-002", "    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;", true},
		{"WEB-002", "    ssl_protocols TLSv1.1 TLSv1.2;", true},
		{"WEB-002", "  # ssl_protocols TLSv1;", false},
		{"WEB-006", "SSLProtocol -all +TLSv1.2 +TLSv1.3", false},
		{"WEB-006", "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1", false},
		{"WEB-006", "SSLProtocol +TLSv1.1 +TLSv1.2", true},
		{"WEB-005", "    Options -Indexes +FollowSymLinks", false},
		{"WEB-005", "    Options Indexes FollowSymLinks", true},
		{"WEB-005", "    Options FollowSymLinks +Indexes", true},
		{"DB-001", "local   all   postgres   peer", false},
		{"DB-001", "host    all   all   0.0.0.0/0   trust", true},
		{"DB-001", "# host  all   all   0.0.0.0/0   trust", false},
		{"AUTH-005", "password\trequisite\t\t\tpam_pwquality.so retry=3", true},
		{"AUTH-005", "password\t[success=1 default=ignore]\tpam_unix.so obscure yescrypt", false},
		{"AUTH-007", "auth required pam_faillock.so preauth", true},
		{"AUTH-009", "readonly TMOUT=900", true},
		{"AUTH-009", "export TMOUT=600", true},
		{"BOOT-001", "password_pbkdf2 root grub.pbkdf2.sha512.10000.ABC", true},
		{"BOOT-001", "set superusers=\"root\"", false},
		{"LOG-003", "*.* @@logs.example.com:514", true},
		{"LOG-003", "action(type=\"omfwd\" target=\"10.0.0.5\" port=\"514\")", true},
		{"LOG-003", "#*.* @@logs.example.com:514", false},
		{"LOG-003", "$FileOwner syslog", false},
		{"SNMP-001", "rocommunity public  default", true},
		{"SNMP-001", "rocommunity s3cr3tC0mm 10.0.0.0/24", false},
		{"BAN-001", "Ubuntu 22.04.4 LTS \\n \\l", true},
		{"BAN-001", "Authorized access only.", false},
		{"PKG-004", "deb [trusted=yes] http://repo.example.com stable main", true},
		{"PKG-004", "deb [signed-by=/usr/share/keyrings/x.gpg] https://repo stable main", false},
		{"USB-001", "install usb-storage /bin/false", true},
	}
	for _, c := range cases {
		if _, ok := byID[c.id]; !ok {
			t.Fatalf("unknown check %s", c.id)
		}
		if got := match(c.id, c.text); got != c.want {
			t.Errorf("%s on %q: got %v want %v", c.id, c.text, got, c.want)
		}
	}
	// none_match assertions on sshd algorithm lists
	weakMAC := regexp.MustCompile(byID["SSH-016"].Assert.Value)
	if weakMAC.MatchString("hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,umac-128-etm@openssh.com") {
		t.Error("SSH-016 flagged a strong MAC list")
	}
	if !weakMAC.MatchString("umac-64-etm@openssh.com,hmac-sha2-256,hmac-sha1") {
		t.Error("SSH-016 missed hmac-sha1/umac-64")
	}
	weakKex := regexp.MustCompile(byID["SSH-017"].Assert.Value)
	if weakKex.MatchString("curve25519-sha256,diffie-hellman-group14-sha256") {
		t.Error("SSH-017 flagged group14-sha256 (strong)")
	}
	if !weakKex.MatchString("curve25519-sha256,diffie-hellman-group14-sha1") {
		t.Error("SSH-017 missed group14-sha1")
	}
}

// Every `sh -c` command in the catalog must be valid POSIX shell syntax.
func TestShellCommandsSyntax(t *testing.T) {
	cs, err := LoadFS(checks.FS)
	if err != nil {
		t.Fatal(err)
	}
	check := func(id string, cmd []string) {
		if len(cmd) == 3 && cmd[0] == "sh" && cmd[1] == "-c" {
			if out, err := exec.Command("sh", "-n", "-c", cmd[2]).CombinedOutput(); err != nil {
				t.Errorf("%s: invalid shell: %v %s", id, err, out)
			}
		}
	}
	for _, c := range cs {
		check(c.ID, c.Source.Cmd)
		if c.When != nil {
			check(c.ID+" (when)", c.When.Source.Cmd)
		}
	}
}

func TestProbeSeverityOverride(t *testing.T) {
	cs, err := LoadFS(checks.FS)
	if err != nil {
		t.Fatal(err)
	}
	var c *Check
	for i := range cs {
		if cs[i].ID == "PE-SYSD-002" {
			c = &cs[i]
		}
	}
	if c == nil || c.Severity != "medium" || c.Source.Key != "systemd_files" {
		t.Fatalf("PE-SYSD-002 metadata: %+v", c)
	}
	f := NewFinding(*c)
	f.Status = Fail
	overrideSeverity(&f, facts.Result{Severity: "low"})
	if f.Severity != "low" {
		t.Fatalf("probe severity must override: %s", f.Severity)
	}
	f = NewFinding(*c)
	f.Status = Pass
	overrideSeverity(&f, facts.Result{Severity: "low"})
	if f.Severity != "medium" {
		t.Fatalf("override applies to failures only: %s", f.Severity)
	}
}
