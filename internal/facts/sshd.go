package facts

import (
	"bufio"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// OpenSSH compiled-in defaults for keys commonly audited (used when the key
// is not set in any config file).
var sshdDefaults = map[string]string{
	"permitrootlogin":         "prohibit-password",
	"passwordauthentication":  "yes",
	"permitemptypasswords":    "no",
	"maxauthtries":            "6",
	"x11forwarding":           "no",
	"logingracetime":          "120",
	"allowtcpforwarding":      "yes",
	"allowagentforwarding":    "yes",
	"permituserenvironment":   "no",
	"hostbasedauthentication": "no",
	"ignorerhosts":            "yes",
	"clientaliveinterval":     "0",
	"pubkeyauthentication":    "yes",
	"loglevel":                "info",
	"banner":                  "none",
}

func (s *Store) loadSSHD() {
	s.sshdOnce.Do(func() {
		s.sshd = map[string]string{}
		if _, err := os.Stat("/etc/ssh/sshd_config"); err != nil {
			s.sshdSkip = SkipNotInstalled
			return
		}
		// Effective config straight from sshd is the most accurate (needs root).
		if s.IsRoot {
			if out, err := Run("sshd", "-T"); err == nil {
				for _, l := range strings.Split(out, "\n") {
					f := strings.Fields(l)
					if len(f) >= 2 {
						k := strings.ToLower(f[0])
						if _, ok := s.sshd[k]; !ok {
							s.sshd[k] = strings.ToLower(strings.Join(f[1:], " "))
						}
					}
				}
				if len(s.sshd) > 10 {
					return
				}
				s.sshd = map[string]string{}
			}
		}
		s.parseSSHDFile("/etc/ssh/sshd_config", 0)
		if len(s.sshd) == 0 && s.sshdPerm && !s.IsRoot {
			s.sshdSkip = SkipRoot
			return
		}
		for k, v := range sshdDefaults {
			if _, ok := s.sshd[k]; !ok {
				s.sshd[k] = v
			}
		}
	})
}

// parseSSHDFile mimics sshd: first value wins, Include is expanded in place,
// Match blocks (conditional) are ignored.
func (s *Store) parseSSHDFile(path string, depth int) {
	if depth > 5 {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			s.sshdPerm = true
		}
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(strings.Replace(line, "=", " ", 1))
		k := strings.ToLower(fields[0])
		if k == "match" {
			return
		}
		if len(fields) < 2 {
			continue
		}
		if k == "include" {
			for _, pat := range fields[1:] {
				if !filepath.IsAbs(pat) {
					pat = filepath.Join("/etc/ssh", pat)
				}
				m, _ := filepath.Glob(pat)
				sort.Strings(m)
				for _, p := range m {
					s.parseSSHDFile(p, depth+1)
				}
			}
			continue
		}
		if _, ok := s.sshd[k]; !ok {
			s.sshd[k] = strings.ToLower(strings.Join(fields[1:], " "))
		}
	}
}

// sshdPorts returns the ports sshd is configured to listen on (default 22).
func (s *Store) sshdPorts() []string {
	s.loadSSHD()
	var ports []string
	for _, p := range strings.Fields(s.sshd["port"]) {
		ports = append(ports, p)
	}
	if len(ports) == 0 {
		ports = []string{"22"}
	}
	return ports
}

// collectSSHDExposed returns the non-loopback listening sockets on sshd's
// configured port(s). Empty means SSH is not reachable from the network.
func (s *Store) collectSSHDExposed() Result {
	l := s.collectListening()
	if l.Err != nil || l.Skip != "" {
		return l
	}
	var v []string
	for _, port := range s.sshdPorts() {
		for _, e := range l.Values {
			if strings.HasSuffix(e, ":"+port) && !strings.HasPrefix(e, "LOCAL:") {
				v = append(v, e)
			}
		}
	}
	return Result{Found: true, Values: v}
}

func (s *Store) collectSSHD(key string) Result {
	s.loadSSHD()
	if s.sshdSkip != "" {
		return Result{Skip: s.sshdSkip, SkipArg: "sshd"}
	}
	v, ok := s.sshd[strings.ToLower(key)]
	if !ok || v == "" {
		return Result{}
	}
	return Result{Found: true, Values: []string{v}}
}
