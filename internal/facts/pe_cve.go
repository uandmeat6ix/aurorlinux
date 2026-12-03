package facts

import (
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"

	"aurorlinux/internal/i18n"
)

// vrange is a half-open affected range: From <= v < To.
type vrange struct{ From, To string }

type cveRule struct {
	ID, Name, Comp string
	Ranges         []vrange
	Pre            func(s *Store) (bool, string) // optional precondition (ok, note)
}

// Local privilege-escalation CVEs. Ranges come from upstream advisories and
// list stable-branch fixes so patched stable kernels are not flagged.
// Distributions backport fixes without changing the upstream version, so a
// match is "possible", to be confirmed against the vendor advisory.
var cveRules = []cveRule{
	{"CVE-2016-5195", "Dirty COW", "kernel",
		[]vrange{{"2.6.22", "4.4.26"}, {"4.5", "4.7.9"}, {"4.8", "4.8.3"}}, nil},
	{"CVE-2022-0847", "Dirty Pipe", "kernel",
		[]vrange{{"5.8", "5.10.102"}, {"5.11", "5.15.25"}, {"5.16", "5.16.11"}}, nil},
	{"CVE-2024-1086", "nf_tables use-after-free", "kernel",
		[]vrange{{"3.15", "4.19.307"}, {"4.20", "5.4.269"}, {"5.5", "5.10.209"}, {"5.11", "5.15.149"},
			{"5.16", "6.1.76"}, {"6.2", "6.6.15"}, {"6.7", "6.7.3"}}, preUserNS},
	{"CVE-2021-4034", "PwnKit (pkexec)", "polkit", []vrange{{"0", "0.121"}}, prePkexecSUID},
	{"CVE-2021-3156", "Baron Samedit", "sudo", []vrange{{"1.8.2", "1.8.32"}, {"1.9.0", "1.9.5p2"}}, nil},
	{"CVE-2023-22809", "sudoedit arbitrary file write", "sudo", []vrange{{"1.8.0", "1.9.12p2"}}, preSudoedit},
	{"CVE-2019-14287", "sudo runas -1 bypass", "sudo", []vrange{{"0", "1.8.28"}}, preRunasNotRoot},
	{"CVE-2023-4911", "Looney Tunables (ld.so)", "glibc", []vrange{{"2.34", "2.39"}}, nil},
}

var reNum = regexp.MustCompile(`\d+`)

// ParseVer turns "5.15.0-91-generic", "1.9.5p2" or "0.105" into numeric parts.
func ParseVer(s string) []int {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, "-+~ "); i >= 0 {
		s = s[:i]
	}
	var out []int
	for _, p := range reNum.FindAllString(s, -1) {
		n, _ := strconv.Atoi(p)
		out = append(out, n)
	}
	return out
}

// CmpVer compares versions, padding with zeros.
func CmpVer(a, b []int) int {
	for i := 0; i < len(a) || i < len(b); i++ {
		x, y := 0, 0
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

// InRanges returns the matching range, if any.
func InRanges(ver string, rs []vrange) (vrange, bool) {
	v := ParseVer(ver)
	for _, r := range rs {
		if CmpVer(v, ParseVer(r.From)) >= 0 && CmpVer(v, ParseVer(r.To)) < 0 {
			return r, true
		}
	}
	return vrange{}, false
}

func firstMatch(re, text string) string {
	m := regexp.MustCompile(re).FindStringSubmatch(text)
	if m == nil {
		return ""
	}
	return m[1]
}

// componentVersion returns the running version of a component ("" if absent).
func (s *Store) componentVersion(comp string) string {
	r := s.cached("ver:"+comp, func() Result {
		var v string
		switch comp {
		case "kernel":
			out, _ := Run("uname", "-r")
			v = strings.TrimSpace(out)
		case "sudo":
			out, _ := Run("sudo", "-V")
			v = firstMatch(`Sudo version (\S+)`, out)
		case "polkit":
			out, _ := Run("pkexec", "--version")
			v = firstMatch(`pkexec version (\S+)`, out)
			if p := ParseVer(v); len(p) > 0 && p[0] >= 100 { // "121" numbering → 0.121
				v = "0." + v
			}
		case "glibc":
			out, _ := Run("getconf", "GNU_LIBC_VERSION")
			v = firstMatch(`glibc (\S+)`, out)
			if v == "" {
				out, _ = Run("ldd", "--version")
				v = firstMatch(`(?m)^ldd .* (\d+\.\d+)\s*$`, out)
			}
		}
		return Result{Found: v != "", Values: []string{v}}
	})
	if !r.Found {
		return ""
	}
	return r.Values[0]
}

var compPkgs = map[string][]string{
	"sudo":   {"sudo"},
	"polkit": {"pkexec", "policykit-1", "polkit"},
	"glibc":  {"libc6", "glibc"},
}

// pkgVersion returns the distro package version (dpkg or rpm) for evidence.
func pkgVersion(comp string) string {
	for _, p := range compPkgs[comp] {
		if _, err := exec.LookPath("dpkg-query"); err == nil {
			if out, err := Run("dpkg-query", "-W", "-f=${Version}", p); err == nil && strings.TrimSpace(out) != "" {
				return p + " " + strings.TrimSpace(out)
			}
		}
		if _, err := exec.LookPath("rpm"); err == nil {
			if out, err := Run("rpm", "-q", "--qf", "%{VERSION}-%{RELEASE}", p); err == nil && !strings.Contains(out, "not installed") {
				return p + " " + strings.TrimSpace(out)
			}
		}
	}
	return "?"
}

func readSys(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func preUserNS(s *Store) (bool, string) {
	if readSys("/proc/sys/kernel/unprivileged_userns_clone") == "0" || readSys("/proc/sys/user/max_user_namespaces") == "0" {
		return false, ""
	}
	if readSys("/proc/sys/kernel/apparmor_restrict_unprivileged_userns") == "1" {
		return false, ""
	}
	return true, i18n.T("cve_pre_userns")
}

func prePkexecSUID(s *Store) (bool, string) {
	p, err := exec.LookPath("pkexec")
	if err != nil {
		return false, ""
	}
	fi, err := os.Stat(p)
	if err != nil || fi.Mode()&os.ModeSetuid == 0 {
		return false, ""
	}
	return true, i18n.T("cve_pre_pkexec", p)
}

func preSudoedit(s *Store) (bool, string) {
	rules, _, _ := s.sudoRules()
	for _, r := range rules {
		if strings.HasPrefix(r.Cmd, "sudoedit") && r.User != "root" {
			return true, i18n.T("cve_pre_rule", r.User+" → "+r.Cmd)
		}
	}
	return false, ""
}

func preRunasNotRoot(s *Store) (bool, string) {
	rules, _, _ := s.sudoRules()
	for _, r := range rules {
		if strings.Contains(r.RunAs, "!root") || strings.Contains(r.RunAs, "!#0") {
			return true, i18n.T("cve_pre_rule", r.User+" → ("+r.RunAs+") "+r.Cmd)
		}
	}
	return false, ""
}

func (s *Store) probeCVE() Result {
	if s.OS != "linux" {
		return Result{Skip: SkipNotApplicable}
	}
	var v []string
	for _, c := range cveRules {
		ver := s.componentVersion(c.Comp)
		if ver == "" {
			continue
		}
		r, ok := InRanges(ver, c.Ranges)
		if !ok {
			continue
		}
		note := ""
		if c.Pre != nil {
			pass, n := c.Pre(s)
			if !pass {
				continue
			}
			note = " · " + n
		}
		verify := i18n.T("cve_verify_k", readSys("/proc/sys/kernel/version"))
		if c.Comp != "kernel" {
			verify = i18n.T("cve_verify", pkgVersion(c.Comp))
		}
		v = append(v, fmt.Sprintf("%s %s — %s %s ∈ [%s, %s)%s · %s", c.ID, c.Name, c.Comp, ver, r.From, r.To, note, verify))
		s.addEdge(Edge{From: NodeEveryone, To: NodeRoot, Via: i18n.T("ge_cve", c.ID, c.Name), Evidence: c.Comp + " " + ver,
			Source: "probe:cve", Possible: true})
	}
	return Result{Found: true, Values: v}
}
