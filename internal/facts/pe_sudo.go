package facts

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"aurorlinux/internal/i18n"
)

// Binaries documented by GTFOBins as able to escape to a shell, or read/write
// arbitrary files, when allowed through sudo (in addition to the SUID list).
var gtfoSudoExtra = map[string]bool{
	"apt": true, "apt-get": true, "aptitude": true, "dpkg": true, "rpm": true, "yum": true, "dnf": true,
	"pip": true, "pip3": true, "npm": true, "gem": true, "journalctl": true, "systemctl": true,
	"service": true, "man": true, "git": true, "ftp": true, "scp": true, "ssh": true, "sftp": true,
	"tcpdump": true, "unzip": true, "mysql": true, "psql": true, "sqlite3": true, "crontab": true,
	"at": true, "screen": true, "tmux": true, "script": true, "su": true, "sudo": true, "podman": true,
	"kubectl": true, "mount": true, "chroot": true, "nsenter": true, "nc": true, "ncat": true,
	"tcsh": true, "fish": true, "ltrace": true, "valgrind": true, "cpio": true, "7z": true, "gcc": true,
	"cc": true, "wish": true, "iftop": true, "tshark": true, "lftp": true, "smbclient": true,
	"busctl": true, "dmesg": true, "ansible-playbook": true, "puppet": true, "make": true,
}

func isGTFO(base string) bool {
	return gtfoSUID[base] || gtfoSudoExtra[base] || gtfoInterp.MatchString(base)
}

type sudoRule struct {
	User, RunAs, Tags, Cmd string
}

var (
	reSudoTag   = regexp.MustCompile(`^([A-Z_]+):\s*`)
	reSudoRule  = regexp.MustCompile(`^(\S+(?:\s*,\s*\S+)*)\s+([^=\s]+)\s*=\s*(.+)$`)
	reSecureEnv = regexp.MustCompile(`env_keep\s*\+?=\s*"?[^,]*\b(LD_PRELOAD|LD_LIBRARY_PATH)\b`)
)

func mergeTag(tags, t string) string {
	set := map[string]bool{}
	for _, x := range strings.Split(tags, ":") {
		if x != "" {
			set[x] = true
		}
	}
	switch t {
	case "PASSWD":
		delete(set, "NOPASSWD")
	case "NOPASSWD":
		delete(set, "PASSWD")
	}
	set[t] = true
	var out []string
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return strings.Join(out, ":")
}

func splitCommas(s string) []string {
	s = strings.ReplaceAll(s, `\,`, "\x00")
	parts := strings.Split(s, ",")
	for i := range parts {
		parts[i] = strings.ReplaceAll(parts[i], "\x00", ",")
	}
	return parts
}

// parseSpec parses "(root) NOPASSWD: /bin/a, /bin/b" — runas and tags carry over.
func parseSpec(user, spec string) []sudoRule {
	var out []sudoRule
	runas, tags := "root", ""
	for _, item := range splitCommas(spec) {
		item = strings.TrimSpace(item)
		if strings.HasPrefix(item, "(") {
			if i := strings.Index(item, ")"); i > 0 {
				runas = strings.TrimSpace(item[1:i])
				item = strings.TrimSpace(item[i+1:])
			}
		}
		for {
			m := reSudoTag.FindStringSubmatch(item)
			if m == nil {
				break
			}
			tags = mergeTag(tags, m[1])
			item = strings.TrimSpace(item[len(m[0]):])
		}
		if item != "" {
			out = append(out, sudoRule{User: user, RunAs: runas, Tags: tags, Cmd: item})
		}
	}
	return out
}

// parseSudoL parses `sudo -l` output into rules and the matching Defaults line.
func parseSudoL(out, user string) ([]sudoRule, string) {
	var rules []sudoRule
	var defs []string
	section := ""
	for _, l := range strings.Split(out, "\n") {
		t := strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(t, "Matching Defaults entries"):
			section = "d"
			continue
		case strings.Contains(t, "may run the following commands"):
			section = "r"
			continue
		case strings.HasPrefix(t, "Runas and Command-specific defaults"):
			section = "x"
			continue
		case t == "":
			continue
		}
		switch section {
		case "d":
			defs = append(defs, t)
		case "r":
			rules = append(rules, parseSpec(user, t)...)
		}
	}
	return rules, strings.Join(defs, ", ")
}

// parseSudoers parses sudoers file content (aliases are not expanded).
func parseSudoers(text string) ([]sudoRule, []string) {
	text = strings.ReplaceAll(text, "\\\n", " ")
	var rules []sudoRule
	var defs []string
	for _, l := range strings.Split(text, "\n") {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "@") {
			continue
		}
		if i := strings.Index(t, " #"); i > 0 {
			t = strings.TrimSpace(t[:i])
		}
		f := strings.Fields(t)
		switch f[0] {
		case "User_Alias", "Runas_Alias", "Host_Alias", "Cmnd_Alias", "Cmd_Alias":
			continue
		}
		if strings.HasPrefix(f[0], "Defaults") {
			defs = append(defs, t)
			continue
		}
		m := reSudoRule.FindStringSubmatch(t)
		if m == nil {
			continue
		}
		for _, u := range strings.Split(m[1], ",") {
			rules = append(rules, parseSpec(strings.TrimSpace(u), m[3])...)
		}
	}
	return rules, defs
}

// sudoListRaw runs `sudo -n -l` once (never prompts for a password).
func (s *Store) sudoListRaw() Result {
	return s.cached("sudo-l", func() Result {
		out, err := Run("sudo", "-n", "-l")
		if errors.Is(err, errNotInstalled) {
			return Result{Skip: SkipNotInstalled, SkipArg: "sudo"}
		}
		lo := strings.ToLower(out)
		if strings.Contains(lo, "password is required") || strings.Contains(lo, "terminal is required") ||
			strings.Contains(lo, "askpass") {
			return Result{Skip: "sudo_pw"}
		}
		return Result{Found: true, Values: []string{out}}
	})
}

// sudoRules returns rules from the current lens: every sudoers rule when root,
// the current user's `sudo -l` otherwise.
func (s *Store) sudoRules() ([]sudoRule, string, Result) {
	if s.IsRoot {
		var rules []sudoRule
		var defs []string
		for _, p := range expand(Source{Paths: []string{"/etc/sudoers", "/etc/sudoers.d/*"}}) {
			txt, err := s.readFile(p)
			if err != nil {
				continue
			}
			r, d := parseSudoers(txt)
			rules = append(rules, r...)
			defs = append(defs, d...)
		}
		return rules, strings.Join(defs, ", "), Result{Found: true}
	}
	raw := s.sudoListRaw()
	if raw.Skip != "" || raw.Err != nil {
		return nil, "", raw
	}
	r, d := parseSudoL(raw.Values[0], s.Identity().Name)
	return r, d, Result{Found: true}
}

func (s *Store) sudoVectors(r sudoRule, secure bool) []string {
	var why []string
	if r.Cmd == "ALL" {
		if strings.Contains(r.Tags, "NOPASSWD") {
			why = append(why, i18n.T("sv_all_nopw", r.RunAs))
		} else {
			why = append(why, i18n.T("sv_all_pw", r.RunAs))
		}
	} else {
		f := strings.Fields(r.Cmd)
		bin := f[0]
		base := filepath.Base(bin)
		if isGTFO(base) {
			why = append(why, i18n.T("sv_gtfo", base))
		}
		if strings.HasPrefix(bin, "/") {
			if m := s.Modifiable(bin); m != "" {
				why = append(why, m)
			}
		} else if !secure && bin != "sudoedit" {
			why = append(why, i18n.T("sv_relative"))
		}
		for _, a := range f[1:] {
			if strings.HasPrefix(a, "/") && !strings.ContainsAny(a, "*?[") {
				if m := s.Modifiable(a); m != "" {
					why = append(why, m)
				}
			}
		}
		if strings.ContainsAny(strings.Join(f[1:], " "), "*?") {
			why = append(why, i18n.T("sv_wildcard"))
		}
	}
	if strings.Contains(r.Tags, "SETENV") {
		why = append(why, i18n.T("sv_setenv"))
	}
	if len(why) == 0 {
		return nil
	}
	tags := ""
	if r.Tags != "" {
		tags = r.Tags + ": "
	}
	ev := fmt.Sprintf("%s → (%s) %s%s ⇒ %s", r.User, r.RunAs, tags, r.Cmd, strings.Join(why, "; "))
	from := s.MeNode()
	if s.IsRoot {
		from = UserNode(r.User)
		if strings.HasPrefix(r.User, "%") {
			from = GroupNode(strings.TrimPrefix(r.User, "%"))
		}
	}
	s.addEdge(Edge{From: from, To: RunAsNode(r.RunAs), Via: i18n.T("ge_sudo", clip(r.Cmd, 60)), Evidence: ev, Source: "probe:sudo_vectors"})
	return []string{ev}
}

func (s *Store) probeSudo() Result {
	rules, defs, st := s.sudoRules()
	if st.Skip != "" || st.Err != nil {
		return st
	}
	secure := strings.Contains(defs, "secure_path")
	var v []string
	for _, r := range rules {
		if r.User == "root" {
			continue
		}
		// As root, full-sudo admins are by design; NOPASSWD ALL is reported by SUD-001.
		if s.IsRoot && r.Cmd == "ALL" {
			continue
		}
		v = append(v, s.sudoVectors(r, secure)...)
	}
	for _, m := range reSecureEnv.FindAllStringSubmatch(defs, -1) {
		v = append(v, i18n.T("sv_preload", m[1]))
		if !s.IsRoot && len(rules) > 0 {
			s.addEdge(Edge{From: s.MeNode(), To: NodeRoot, Via: i18n.T("ge_preload", m[1]), Source: "probe:sudo_vectors"})
		}
	}
	return Result{Found: true, Values: dedupeKeep(v)}
}

// securePath returns sudo's secure_path directories, if known.
func (s *Store) securePath() []string {
	_, defs, _ := s.sudoRules()
	m := regexp.MustCompile(`secure_path\s*=\s*"?([^",\s]+)`).FindStringSubmatch(defs)
	if m == nil {
		return nil
	}
	return strings.Split(strings.ReplaceAll(m[1], `\:`, ":"), ":")
}

func dedupeKeep(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range in {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}
