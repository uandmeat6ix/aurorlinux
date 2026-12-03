package facts

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"aurorlinux/internal/i18n"
)

// userlandScan is one bounded walk over user/application areas that feeds the
// credential and unusual-SUID probes. Secret VALUES are never stored: only
// path, line, type and length.
type userlandScan struct {
	suid, history, files, keys, backups []string
}

var scanRoots = map[string][]string{
	"linux":  {"/home", "/root", "/var/www", "/srv", "/opt", "/var/backups", "/tmp", "/var/tmp", "/dev/shm", "/usr/local", "/etc"},
	"darwin": {"/Users", "/var/root", "/opt", "/usr/local", "/private/etc", "/private/tmp", "/Library/WebServer"},
}

var scanSkipDirs = map[string]bool{"node_modules": true, ".cache": true, ".npm": true, ".cargo": true,
	".rustup": true, "__pycache__": true, "site-packages": true, "dist-packages": true, "venv": true,
	".venv": true, ".Trash": true, ".gradle": true, ".m2": true, "vendor": true, "proc": true,
	"Pictures": true, "Movies": true, "Music": true, ".git": true,
	// test data, examples and package stores: fixture "secrets", never real ones
	"test": true, "tests": true, "testdata": true, "__tests__": true, "fixtures": true, "spec": true,
	"examples": true, "example": true, ".oh-my-zsh": true, "Cellar": true, "Caskroom": true,
	"gems": true, "sample": true, "samples": true, "doc": true, "docs": true, "documentation": true}

var historyNames = map[string]bool{".bash_history": true, ".zsh_history": true, ".sh_history": true,
	".mysql_history": true, ".psql_history": true, ".python_history": true, ".sqlite_history": true,
	".rediscli_history": true, ".node_repl_history": true, ".ash_history": true, ".histfile": true}

var credNames = map[string]bool{".netrc": true, ".git-credentials": true, ".pgpass": true, ".my.cnf": true,
	"wp-config.php": true, "config.php": true, "settings.py": true, "database.yml": true, "secrets.yml": true,
	"application.properties": true, "application.yml": true, "credentials": true, ".vault-token": true,
	".s3cfg": true, ".boto": true, ".htpasswd": true, "docker-compose.yml": true, "docker-compose.yaml": true,
	"debian.cnf": true, "config.json": true, "config": true, ".env": true}

var (
	reKeyName = regexp.MustCompile(`^id_(rsa|dsa|ecdsa|ed25519)$|\.(pem|key|ppk)$`)
	// Copies of auth databases, password vaults and DB dumps named as such
	// (plain *.sql files are usually schemas/seeds, not dumps).
	// passwd/group copies are public by design, so only secret databases count.
	reBackupName = regexp.MustCompile(`(?i)^(shadow|gshadow|sudoers|master\.passwd)(-|~|\.(bak|old|orig|save|backup|\d{6,}))$|\.kdbx$|\.dump$|(dump|backup|bak)[^/]*\.(sql|sql\.gz)$`)
)

type secretRule struct {
	typ string
	re  *regexp.Regexp
}

var secretRules = []secretRule{
	{"private key", regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----`)},
	{"AWS access key", regexp.MustCompile(`\b((?:AKIA|ASIA)[0-9A-Z]{16})\b`)},
	{"GitHub token", regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9]{36,})\b`)},
	{"Slack token", regexp.MustCompile(`\b(xox[abposr]-[A-Za-z0-9-]{10,})`)},
	{"URL with credentials", regexp.MustCompile(`\b[a-z][a-z0-9+.-]*://[^/\s:@'"]+:([^@\s'"/]{3,})@`)},
	{"password/secret", regexp.MustCompile(`(?i)\b(?:pass(?:word|wd)?|pwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|access[_-]?token|db[_-]?pass(?:word)?)\b["']?\s*(?:=>|[:=])\s*["']?([^\s"'#;,<>{}()$%]{4,})`)},
}

var historyRules = []secretRule{
	{"sshpass -p", regexp.MustCompile(`(?i)\bsshpass\s+-p\s*['"]?([^\s'"]+)`)},
	{"mysql -p", regexp.MustCompile(`\bmysql(?:dump|admin)?\b[^\n]*\s-p['"]?([^\s'"]{3,})`)},
	{"--password", regexp.MustCompile(`(?i)--password[= ]['"]?([^\s'"]{3,})`)},
	{"curl -u user:pass", regexp.MustCompile(`\bcurl\b[^\n]*\s-u\s+['"]?[^\s:'"]+:([^\s'"]+)`)},
	{"echo … | sudo -S", regexp.MustCompile(`echo\s+['"]?([^\s'"|]+)['"]?\s*\|\s*sudo\s+-S`)},
	{"export *TOKEN/SECRET*", regexp.MustCompile(`(?i)\bexport\s+\w*(?:TOKEN|SECRET|PASSWORD|PASSWD|APIKEY|API_KEY)\w*=['"]?([^\s'"]{6,})`)},
}

var placeholderValues = map[string]bool{"password": true, "null": true, "none": true, "true": true,
	"false": true, "xxxx": true, "****": true, "changeme_please": true, "example": true, "yourpassword": true,
	"your_password": true, "secret": true, "required": true, "optional": true, "string": true}

func redact(path string, line int, typ, val string) string {
	return fmt.Sprintf("%s:%d — %s [%s]", path, line, typ, i18n.T("redacted", len(val)))
}

func scanText(path string, data []byte, rules []secretRule, max int) []string {
	var out []string
	for i, line := range strings.Split(string(data), "\n") {
		if len(line) > 4096 {
			continue
		}
		for _, r := range rules {
			m := r.re.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			val := m[0]
			if len(m) > 1 {
				val = m[1]
			}
			if placeholderValues[strings.ToLower(val)] {
				continue
			}
			out = append(out, redact(path, i+1, r.typ, val))
			break
		}
		if len(out) >= max {
			break
		}
	}
	return out
}

// keyEncrypted reports whether a PEM/OpenSSH private key is passphrase-protected.
func keyEncrypted(data []byte) bool {
	if bytes.Contains(data, []byte("ENCRYPTED")) {
		return true
	}
	if !bytes.Contains(data, []byte("BEGIN OPENSSH PRIVATE KEY")) {
		return false
	}
	var b64 strings.Builder
	for _, l := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(l, "-----") {
			b64.WriteString(strings.TrimSpace(l))
		}
	}
	raw, err := base64.StdEncoding.DecodeString(b64.String())
	magic := []byte("openssh-key-v1\x00")
	if err != nil || !bytes.HasPrefix(raw, magic) || len(raw) < len(magic)+4 {
		return false
	}
	n := int(binary.BigEndian.Uint32(raw[len(magic):]))
	start := len(magic) + 4
	if start+n > len(raw) {
		return false
	}
	return string(raw[start:start+n]) != "none"
}

func isBinary(b []byte) bool {
	if len(b) > 1024 {
		b = b[:1024]
	}
	return bytes.IndexByte(b, 0) >= 0
}

func (s *Store) userland() userlandScan {
	s.scanOnce.Do(func() {
		roots := scanRoots[s.OS]
		deadline := time.Now().Add(40 * time.Second)
		n := 0
		const maxEach = 60
		for _, root := range roots {
			isHome := root == "/Users" || root == "/home"
			filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
				if err != nil {
					return nil
				}
				if n++; n > walkLimit || time.Now().After(deadline) {
					return filepath.SkipAll
				}
				name := d.Name()
				if d.IsDir() {
					if name == ".git" { // only the repo config may embed credentials
						s.scanCredFile(filepath.Join(p, "config"), maxEach)
					}
					if p != root && (scanSkipDirs[name] || (isHome && name == "Library")) {
						return filepath.SkipDir
					}
					return nil
				}
				if !d.Type().IsRegular() {
					return nil
				}
				info, err := d.Info()
				if err != nil {
					return nil
				}
				mode := info.Mode()
				if mode&(fs.ModeSetuid|fs.ModeSetgid) != 0 && !strings.HasPrefix(root, "/etc") && len(s.scan.suid) < maxEach {
					kind := "SUID"
					if mode&fs.ModeSetuid == 0 {
						kind = "SGID"
					}
					s.scan.suid = append(s.scan.suid, i18n.T("suid_unusual", p, kind, Owner(p)))
				}
				switch {
				case historyNames[name]:
					if len(s.scan.history) < maxEach && s.exposedOrAny(p, info, true) {
						if data := readSmall(p); data != nil {
							rules := append(append([]secretRule{}, historyRules...), secretRules[1:]...)
							hits := scanText(p, data, rules, 3)
							s.scan.history = append(s.scan.history, hits...)
							if len(hits) > 0 {
								s.credEdge(p, hits[0], "probe:cred_history")
							}
						}
					}
				case reKeyName.MatchString(name):
					if len(s.scan.keys) >= maxEach || !s.exposedRead(p, info) || (!s.IsRoot && s.ownedByMe(info)) {
						return nil
					}
					if data := readSmall(p); data != nil && bytes.Contains(data, []byte("PRIVATE KEY-----")) {
						state := i18n.T("key_plain")
						if keyEncrypted(data) {
							state = i18n.T("key_enc")
						}
						s.scan.keys = append(s.scan.keys, i18n.T("key_found", p, state, Owner(p)))
						if o := Owner(p); o != "" {
							s.addEdge(Edge{From: s.readerNode(), To: UserNode(o), Via: i18n.T("ge_key", o), Evidence: p,
								Source: "probe:cred_keys", Possible: keyEncrypted(data)})
						}
					}
				case reBackupName.MatchString(name):
					// Own backups give a non-root user nothing new; others' do.
					if len(s.scan.backups) < maxEach && s.exposedRead(p, info) && (s.IsRoot || !s.ownedByMe(info)) {
						s.scan.backups = append(s.scan.backups, i18n.T("backup_found", p, Owner(p), info.Size()))
						if strings.Contains(strings.ToLower(name), "shadow") || strings.Contains(strings.ToLower(name), "master.passwd") {
							s.addEdge(Edge{From: s.readerNode(), To: NodeRoot, Via: i18n.T("ge_shadowbak", p), Source: "probe:cred_backups", Possible: true})
						}
					}
				case credNames[name] || strings.HasPrefix(name, ".env") || strings.HasSuffix(name, ".env"):
					if name == "config" && filepath.Base(filepath.Dir(p)) != ".kube" {
						return nil
					}
					if name == "config.json" && filepath.Base(filepath.Dir(p)) != ".docker" {
						return nil
					}
					if name == "credentials" && filepath.Base(filepath.Dir(p)) != ".aws" {
						return nil
					}
					s.scanCredFile(p, maxEach)
				}
				return nil
			})
		}
	})
	return s.scan
}

// exposedOrAny: history files are reported for any user as root (passwords in
// history are a finding by themselves), and when readable otherwise.
func (s *Store) exposedOrAny(p string, fi os.FileInfo, history bool) bool {
	if s.IsRoot && history {
		return true
	}
	return s.exposedRead(p, fi)
}

func (s *Store) scanCredFile(p string, max int) {
	if len(s.scan.files) >= max {
		return
	}
	fi, err := os.Stat(p)
	if err != nil || !fi.Mode().IsRegular() || !s.exposedRead(p, fi) {
		return
	}
	if data := readSmall(p); data != nil {
		hits := scanText(p, data, secretRules, 3)
		s.scan.files = append(s.scan.files, hits...)
		if len(hits) > 0 {
			s.credEdge(p, hits[0], "probe:cred_files")
		}
	}
}

func readSmall(p string) []byte {
	fi, err := os.Stat(p)
	if err != nil || fi.Size() > 1<<20 {
		return nil
	}
	b, err := os.ReadFile(p)
	if err != nil || isBinary(b) {
		return nil
	}
	return b
}

func (s *Store) probeSUIDUnusual() Result {
	return Result{Found: true, Values: s.userland().suid}
}
func (s *Store) probeCredHistory() Result {
	return Result{Found: true, Values: s.userland().history}
}
func (s *Store) probeCredFiles() Result {
	return Result{Found: true, Values: s.userland().files}
}
func (s *Store) probeCredKeys() Result {
	return Result{Found: true, Values: s.userland().keys}
}
func (s *Store) probeCredBackups() Result {
	return Result{Found: true, Values: s.userland().backups}
}

// adminGroups can run sudo with their own password.
var adminGroups = map[string]bool{"sudo": true, "wheel": true, "admin": true}

// credEdge links a reader to the owner of a file holding a secret (password
// reuse is likely, so the edge is "possible"). A secret in the auditing
// user's own history leads to root only if that user is a sudo admin.
func (s *Store) credEdge(path, evidence, source string) {
	owner := Owner(path)
	if owner == "" {
		return
	}
	if !s.IsRoot && owner == s.Identity().Name {
		for _, g := range s.Identity().Groups {
			if adminGroups[g] {
				key := "ge_ownpwf"
				if source == "probe:cred_history" {
					key = "ge_ownpw"
				}
				s.addEdge(Edge{From: s.MeNode(), To: NodeRoot, Via: i18n.T(key, g), Evidence: evidence, Source: source, Possible: true})
				return
			}
		}
		return
	}
	s.addEdge(Edge{From: s.readerNode(), To: UserNode(owner), Via: i18n.T("ge_secret", owner), Evidence: evidence, Source: source, Possible: true})
}
