package facts

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestParseProcNet(t *testing.T) {
	dir := t.TempDir()
	tcp := filepath.Join(dir, "tcp")
	// 0.0.0.0:22 LISTEN, 127.0.0.1:631 LISTEN, 10.0.0.5:5432 LISTEN, ESTABLISHED socket ignored
	os.WriteFile(tcp, []byte(`  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1
   1: 0100007F:0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1
   2: 0500000A:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 3 1
   3: 0500000A:0016 0600000A:D431 01 00000000:00000000 00:00000000 00000000     0        0 4 1
`), 0o644)
	got := parseProcNet(tcp)
	want := []string{"ALL:22", "LOCAL:631", "10.0.0.5:5432"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}

	tcp6 := filepath.Join(dir, "tcp6")
	// [::]:6379 LISTEN and [::1]:8080 LISTEN
	os.WriteFile(tcp6, []byte(`  sl  local_address                         remote_address                        st
   0: 00000000000000000000000000000000:18EB 00000000000000000000000000000000:0000 0A
   1: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A
`), 0o644)
	got = parseProcNet(tcp6)
	want = []string{"ALL:6379", "LOCAL:8080"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("tcp6 got %v want %v", got, want)
	}
}

func TestParseSSHD(t *testing.T) {
	dir := t.TempDir()
	inc := filepath.Join(dir, "conf.d")
	os.Mkdir(inc, 0o755)
	// Included file comes first, so its value must win (first value wins).
	os.WriteFile(filepath.Join(inc, "50-cloud.conf"), []byte("PasswordAuthentication yes\n"), 0o644)
	main := filepath.Join(dir, "sshd_config")
	os.WriteFile(main, []byte(`# comment
Include `+inc+`/*.conf
PermitRootLogin no
PasswordAuthentication no
MaxAuthTries=3
Match User bob
  PermitRootLogin yes
`), 0o644)
	s := &Store{sshd: map[string]string{}}
	s.parseSSHDFile(main, 0)
	cases := map[string]string{"permitrootlogin": "no", "passwordauthentication": "yes", "maxauthtries": "3"}
	for k, v := range cases {
		if s.sshd[k] != v {
			t.Errorf("%s = %q, want %q", k, s.sshd[k], v)
		}
	}
}

func TestExtract(t *testing.T) {
	got, _ := extract("root ALL=(ALL) ALL\n%admin ALL=(ALL) NOPASSWD: ALL\n# x NOPASSWD: ALL\n", `^[^#\n]*NOPASSWD:\s*ALL\s*$`)
	if len(got) != 1 {
		t.Fatalf("expected 1 match, got %v", got)
	}
}
