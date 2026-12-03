package facts

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestParseSudoL(t *testing.T) {
	out := `Matching Defaults entries for bob on web01:
    env_reset, mail_badpass, secure_path=/usr/local/sbin\:/usr/local/bin\:/usr/sbin, env_keep+=LD_PRELOAD

User bob may run the following commands on web01:
    (root) NOPASSWD: /usr/bin/find, /usr/bin/less /var/log/*
    (ALL : ALL) ALL
    (www-data) SETENV: /opt/app/run.sh
`
	rules, defs := parseSudoL(out, "bob")
	if len(rules) != 4 {
		t.Fatalf("want 4 rules, got %d: %+v", len(rules), rules)
	}
	if rules[1].Cmd != "/usr/bin/less /var/log/*" || rules[1].Tags != "NOPASSWD" || rules[1].RunAs != "root" {
		t.Errorf("tags/runas must carry over: %+v", rules[1])
	}
	if rules[2].RunAs != "ALL : ALL" || rules[2].Cmd != "ALL" {
		t.Errorf("bad ALL rule: %+v", rules[2])
	}
	if rules[3].Tags != "SETENV" || rules[3].RunAs != "www-data" {
		t.Errorf("bad SETENV rule: %+v", rules[3])
	}
	if !reSecureEnv.MatchString(defs) || !strings.Contains(defs, "secure_path") {
		t.Errorf("defaults not captured: %q", defs)
	}
}

func TestParseSudoers(t *testing.T) {
	txt := `Defaults env_reset
Defaults env_keep += "LD_LIBRARY_PATH"
Cmnd_Alias BACKUP = /usr/bin/tar
root ALL=(ALL:ALL) ALL
%admin ALL=(ALL) ALL
deploy, ci ALL=(root) NOPASSWD: /usr/bin/systemctl restart app, \
    /usr/bin/vim /etc/app.conf
# comment
`
	rules, defs := parseSudoers(txt)
	if len(defs) != 2 {
		t.Errorf("want 2 defaults, got %v", defs)
	}
	var deploy []sudoRule
	for _, r := range rules {
		if r.User == "deploy" {
			deploy = append(deploy, r)
		}
	}
	if len(deploy) != 2 || deploy[1].Cmd != "/usr/bin/vim /etc/app.conf" || deploy[1].Tags != "NOPASSWD" {
		t.Errorf("continuation/multi-user parsing failed: %+v", deploy)
	}
}

func TestSudoVectorsGTFO(t *testing.T) {
	s := NewStore()
	v := s.sudoVectors(sudoRule{User: "bob", RunAs: "root", Tags: "NOPASSWD", Cmd: "/usr/bin/find"}, true)
	if len(v) != 1 || !strings.Contains(v[0], "find") {
		t.Errorf("find should be a GTFOBins vector: %v", v)
	}
	if v := s.sudoVectors(sudoRule{User: "bob", RunAs: "root", Cmd: "/usr/bin/systemctl restart nginx"}, true); len(v) == 0 {
		t.Errorf("systemctl is GTFOBins-escapable (pager), expected a vector")
	}
}

func TestParseCrontab(t *testing.T) {
	txt := `SHELL=/bin/sh
PATH=/home/bob/bin:/usr/bin:/bin
# m h dom mon dow user command
17 * * * * root cd / && run-parts --report /etc/cron.hourly
*/5 * * * * root /opt/backup/backup.sh > /dev/null 2>&1
@reboot www-data /var/www/start.sh
`
	jobs := parseCrontab(txt, true, "")
	if len(jobs) != 3 {
		t.Fatalf("want 3 jobs, got %d: %+v", len(jobs), jobs)
	}
	if jobs[1].User != "root" || !strings.Contains(jobs[1].Cmd, "/opt/backup/backup.sh") {
		t.Errorf("bad job: %+v", jobs[1])
	}
	if jobs[2].User != "www-data" || jobs[0].Path[0] != "/home/bob/bin" {
		t.Errorf("bad @reboot/PATH parsing: %+v", jobs)
	}
	got := absPaths(jobs[1].Cmd)
	if len(got) != 1 || got[0] != "/opt/backup/backup.sh" {
		t.Errorf("absPaths should skip /dev/null: %v", got)
	}
}

func TestCVERanges(t *testing.T) {
	cases := []struct {
		id, ver string
		want    bool
	}{
		{"CVE-2022-0847", "5.15.0-91-generic", true}, // upstream 5.15.0 < 5.15.25 (distro may have backported)
		{"CVE-2022-0847", "5.15.25", false},
		{"CVE-2022-0847", "5.10.102", false},
		{"CVE-2022-0847", "5.13.4", true}, // EOL branch, below mainline fix
		{"CVE-2022-0847", "4.19.0", false},
		{"CVE-2022-0847", "6.1.0", false},
		{"CVE-2016-5195", "3.10.0-1160.el7.x86_64", true},
		{"CVE-2016-5195", "4.18.0-513.el8", false},
		{"CVE-2024-1086", "6.1.75", true},
		{"CVE-2024-1086", "6.1.76", false},
		{"CVE-2024-1086", "6.8.0", false},
		{"CVE-2021-3156", "1.8.31p2", true},
		{"CVE-2021-3156", "1.8.32", false},
		{"CVE-2021-3156", "1.9.5p1", true},
		{"CVE-2021-3156", "1.9.5p2", false},
		{"CVE-2021-3156", "1.9.9", false},
		{"CVE-2021-4034", "0.105", true},
		{"CVE-2021-4034", "0.121", false},
		{"CVE-2023-4911", "2.35", true},
		{"CVE-2023-4911", "2.39", false},
		{"CVE-2023-4911", "2.31", false},
	}
	byID := map[string]cveRule{}
	for _, r := range cveRules {
		byID[r.ID] = r
	}
	for _, c := range cases {
		_, got := InRanges(c.ver, byID[c.id].Ranges)
		if got != c.want {
			t.Errorf("%s %s: got %v want %v", c.id, c.ver, got, c.want)
		}
	}
}

func TestScanTextRedacts(t *testing.T) {
	secret := "S3cr3tPassw0rd!"
	data := []byte("ok line\nmysql -u root -p" + secret + " db\nexport API_TOKEN=" + secret + "\n")
	rules := append(append([]secretRule{}, historyRules...), secretRules[1:]...)
	out := scanText("/home/bob/.bash_history", data, rules, 5)
	if len(out) != 2 {
		t.Fatalf("want 2 hits, got %v", out)
	}
	for _, o := range out {
		if strings.Contains(o, secret) || strings.Contains(o, "S3cr") {
			t.Fatalf("secret leaked in output: %q", o)
		}
	}
	if !strings.Contains(out[0], ":2 ") {
		t.Errorf("line number missing: %q", out[0])
	}
	// placeholders and templated values are ignored
	if got := scanText("x", []byte("password = ${DB_PASSWORD}\npassword: password\n"), secretRules, 5); len(got) != 0 {
		t.Errorf("placeholders should be ignored: %v", got)
	}
}

func TestKeyEncrypted(t *testing.T) {
	legacy := []byte("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,AA\n\nabc\n-----END RSA PRIVATE KEY-----\n")
	if !keyEncrypted(legacy) {
		t.Error("legacy encrypted PEM not detected")
	}
	// openssh-key-v1 with ciphername "none": magic + uint32(4) + "none"
	raw := append([]byte("openssh-key-v1\x00"), 0, 0, 0, 4, 'n', 'o', 'n', 'e')
	plain := []byte("-----BEGIN OPENSSH PRIVATE KEY-----\n" + b64(raw) + "\n-----END OPENSSH PRIVATE KEY-----\n")
	if keyEncrypted(plain) {
		t.Error("unencrypted OpenSSH key reported as encrypted")
	}
	raw = append([]byte("openssh-key-v1\x00"), 0, 0, 0, 10)
	raw = append(raw, []byte("aes256-ctr")...)
	enc := []byte("-----BEGIN OPENSSH PRIVATE KEY-----\n" + b64(raw) + "\n-----END OPENSSH PRIVATE KEY-----\n")
	if !keyEncrypted(enc) {
		t.Error("encrypted OpenSSH key not detected")
	}
}

func TestCapList(t *testing.T) {
	// cap_setuid (7) + cap_net_raw (13)
	got := CapList(1<<7|1<<13, true)
	if len(got) != 1 || got[0] != "cap_setuid" {
		t.Errorf("only dangerous caps expected, got %v", got)
	}
	if parseCapHex("0000003fffffffff") == 0 {
		t.Error("hex parse failed")
	}
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func TestAccountsSystemShellAndDupUID(t *testing.T) {
	s := NewStore()
	s.OS = "linux"
	passwd := "root:x:0:0:root:/root:/bin/bash\n" +
		"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n" +
		"backup:x:34:34:backup:/var/backups:/bin/sh\n" +
		"sync:x:4:65534:sync:/bin:/bin/sync\n" +
		"bob:x:1000:1000::/home/bob:/bin/bash\n" +
		"toor:x:1000:1000::/home/toor:/bin/bash\n"
	e := &entry{}
	e.once.Do(func() { e.res = Result{Found: true, Values: []string{passwd}} })
	s.cache["file:/etc/passwd"] = e

	got := s.collectAccounts("system_shell")
	if len(got.Values) != 1 || !strings.HasPrefix(got.Values[0], "backup (uid 34)") {
		t.Errorf("system_shell: %v", got.Values)
	}
	got = s.collectAccounts("dup_uid")
	if len(got.Values) != 1 || got.Values[0] != "uid 1000: bob, toor" {
		t.Errorf("dup_uid: %v", got.Values)
	}
}
