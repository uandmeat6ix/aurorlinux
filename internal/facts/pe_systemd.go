package facts

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"aurorlinux/internal/i18n"
)

// systemd analysis (PE-SYSD-001 / PE-SYSD-002).
//
// Units are resolved by systemd itself (`systemctl show`), so masks,
// precedence (/etc > /run > /usr/local/lib > /usr/lib) and drop-ins are the
// ones systemd actually applies. Without a running systemd (containers,
// chroots) the same rules are applied to the unit files on disk.
//
// Each path of a root service is classified by how it is used:
//   - exec class (PE-SYSD-001, critical): the unit file, its drop-ins, the
//     executable of every Exec* line, or the script an interpreter runs.
//     Whoever can modify them runs code as root.
//   - file class (PE-SYSD-002, medium/low): any other path in the command
//     (arguments, output and log files, redirections inside sh -c). Replacing
//     it with a symlink makes root write to / read an attacker-chosen file:
//     file overwrite, not direct code execution.

// sdDirs is systemd's system unit search path in precedence order.
var sdDirs = []string{"/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system",
	"/usr/lib/systemd/system", "/lib/systemd/system"}

type execCmd struct {
	Path string   // executable
	Argv []string // argv as systemd will run it (argv[0] included)
}

type unitInfo struct {
	Name          string
	LoadState     string // loaded, masked, not-found…
	UnitFileState string // enabled, disabled, static, masked… ("" when unknown)
	ActiveState   string // active, inactive… ("" when unknown)
	Fragment      string
	DropIns       []string
	User          string
	Execs         []execCmd
}

// modFunc explains who (other than root) can modify path, and their graph node.
type modFunc func(path string) (desc, node string)

type sdFinding struct {
	Text     string
	Node     string
	Via      string
	Evidence string
	LowRisk  bool // file class: only system accounts can write
}

type sdAnalysis struct {
	Exec   []sdFinding
	Files  []sdFinding
	Units  int // units analysed (after skipping masked/disabled/non-root)
	Source string
}

func (s *Store) systemdAnalysis() sdAnalysis {
	s.sdOnce.Do(func() {
		units, src := s.systemdUnits()
		s.sd = classifyUnits(units, s.ModifiableBy, s.nodeHumans)
		s.sd.Source = src
		for _, d := range sdDirs {
			if w, n := s.writer(d); w != "" {
				s.sd.Exec = append(s.sd.Exec, sdFinding{Text: i18n.T("sd_dir", d, w), Node: n, Via: i18n.T("ge_sddir", d)})
			}
		}
	})
	return s.sd
}

func (s *Store) probeSystemd() Result {
	if s.OS != "linux" {
		return Result{Skip: SkipNotApplicable}
	}
	a := s.systemdAnalysis()
	var v []string
	for _, f := range a.Exec {
		v = append(v, f.Text)
		s.addEdge(Edge{From: f.Node, To: NodeRoot, Via: f.Via, Evidence: f.Evidence, Source: "probe:systemd"})
	}
	return Result{Found: true, Values: dedupeKeep(v)}
}

func (s *Store) probeSystemdFiles() Result {
	if s.OS != "linux" {
		return Result{Skip: SkipNotApplicable}
	}
	a := s.systemdAnalysis()
	var v []string
	allLow := len(a.Files) > 0
	for _, f := range a.Files {
		v = append(v, f.Text)
		if !f.LowRisk {
			allLow = false
			// Conditional: needs the service to (re)start and a useful target file.
			s.addEdge(Edge{From: f.Node, To: NodeRoot, Via: f.Via, Evidence: f.Evidence, Source: "probe:systemd_files", Possible: true})
		}
	}
	r := Result{Found: true, Values: dedupeKeep(v)}
	if allLow {
		r.Severity = "low"
	}
	return r
}

// classifyUnits applies the exec/file classification to resolved units.
// humans reports whether a writer node includes accounts with a login
// (UID ≥ 1000 or a login shell) and describes its members.
func classifyUnits(units []unitInfo, mod modFunc, humans func(node string) (bool, string)) sdAnalysis {
	var a sdAnalysis
	for _, u := range units {
		if u.LoadState != "" && u.LoadState != "loaded" {
			continue // masked, not-found, bad-setting…
		}
		if u.UnitFileState == "masked" || u.Fragment == "/dev/null" {
			continue
		}
		if u.UnitFileState == "disabled" && u.ActiveState == "inactive" {
			continue // cannot be triggered by an attacker
		}
		if u.User != "" && u.User != "root" && u.User != "0" {
			continue
		}
		a.Units++
		for _, f := range append([]string{u.Fragment}, u.DropIns...) {
			if f == "" {
				continue
			}
			if w, n := mod(f); w != "" {
				a.Exec = append(a.Exec, sdFinding{Text: i18n.T("sd_unit", f, w), Node: n,
					Via: i18n.T("ge_unit", filepath.Base(f)), Evidence: w})
			}
		}
		for _, e := range u.Execs {
			execPaths, filePaths := splitExec(e)
			for _, p := range execPaths {
				if m, n := mod(p); m != "" {
					a.Exec = append(a.Exec, sdFinding{Text: i18n.T("sd_exec", u.Name, m), Node: n,
						Via: i18n.T("ge_service", u.Name, p), Evidence: m})
				}
			}
			for _, p := range filePaths {
				m, n := mod(p)
				if m == "" {
					continue
				}
				f := sdFinding{Text: i18n.T("sd_file", u.Name, m), Node: n,
					Via: i18n.T("ge_svcfile", p, u.Name), Evidence: m}
				if h, members := humans(n); !h {
					f.LowRisk = true
					f.Text += " " + i18n.T("sd_file_sys", members)
				}
				a.Files = append(a.Files, f)
			}
		}
	}
	return a
}

var interpreters = regexp.MustCompile(`^(sh|bash|dash|zsh|ksh|busybox|python[0-9.]*|perl|ruby|node|php[0-9.]*|lua[0-9.]*)$`)

// splitExec separates the paths whose modification means code execution
// (the executable, the script an interpreter runs, the first command of
// `sh -c`) from the other paths in the command line.
func splitExec(e execCmd) (execPaths, filePaths []string) {
	add := func(dst *[]string, p string) {
		p = filepath.Clean(p)
		for _, x := range *dst {
			if x == p {
				return
			}
		}
		*dst = append(*dst, p)
	}
	if e.Path != "" {
		add(&execPaths, e.Path)
	}
	args := e.Argv
	if len(args) > 0 {
		args = args[1:]
	}
	if interpreters.MatchString(filepath.Base(e.Path)) {
		for i := 0; i < len(args); i++ {
			a := args[i]
			if a == "-c" {
				// Command string: its first word is executed; the rest are
				// arguments or redirections.
				cmd := strings.Join(args[i+1:], " ")
				for _, p := range shellCommands(cmd) {
					add(&execPaths, p)
				}
				args = args[i+1:]
				break
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			if strings.HasPrefix(a, "/") {
				add(&execPaths, a) // script run by the interpreter
				args = args[i+1:]
			}
			break
		}
	}
	for _, p := range absPaths(strings.Join(args, " ")) {
		if isExec := contains(execPaths, p); isExec || skipFilePath(p) {
			continue
		}
		add(&filePaths, p)
	}
	return
}

// shellCommands returns the absolute command words of a shell command string
// (first word and the first word after ; | && ||).
func shellCommands(cmd string) []string {
	var out []string
	expect := true
	for _, t := range strings.FieldsFunc(cmd, func(r rune) bool { return r == ' ' || r == '\t' || r == '\'' || r == '"' }) {
		switch t {
		case ";", "|", "&&", "||", "&":
			expect = true
			continue
		}
		if expect {
			w := strings.TrimLeft(t, "(")
			if strings.HasPrefix(w, "/") {
				out = append(out, filepath.Clean(w))
			}
			expect = strings.HasSuffix(t, ";")
			continue
		}
		if strings.HasSuffix(t, ";") {
			expect = true
		}
	}
	return out
}

func skipFilePath(p string) bool {
	for _, pre := range []string{"/dev/", "/proc/", "/sys/"} {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	return p == "/" || p == "/dev/null"
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// nodeHumans reports whether a writer node includes accounts that can log in.
func (s *Store) nodeHumans(node string) (bool, string) {
	switch {
	case strings.HasPrefix(node, "group:"):
		g := strings.TrimPrefix(node, "group:")
		members := groupMembers(s)[g]
		human := false
		for _, m := range members {
			if s.isHuman(m) {
				human = true
			}
		}
		desc := g + ": " + strings.Join(members, ", ")
		if len(members) == 0 {
			desc = g + ": -"
		}
		return human, desc
	case strings.HasPrefix(node, "user:"):
		u := strings.TrimPrefix(node, "user:")
		return s.isHuman(u), u
	}
	return true, node // everyone
}

// isHuman: UID ≥ 1000 (except nobody) or a login shell.
func (s *Store) isHuman(name string) bool {
	txt, err := s.readFile("/etc/passwd")
	if err != nil {
		return true // unknown: stay conservative
	}
	for _, l := range strings.Split(txt, "\n") {
		f := strings.Split(l, ":")
		if len(f) < 7 || f[0] != name {
			continue
		}
		uid, _ := strconv.Atoi(f[2])
		shell := filepath.Base(strings.TrimSpace(f[6]))
		nologin := shell == "nologin" || shell == "false" || shell == "sync" || shell == "halt" || shell == "shutdown" || shell == ""
		return (uid >= 1000 && uid != 65534) || !nologin
	}
	return true
}

// ---- unit resolution -------------------------------------------------------

func (s *Store) systemdUnits() ([]unitInfo, string) {
	if units, ok := systemctlUnits(); ok {
		return units, "systemctl"
	}
	return unitsFromFiles(sdDirs), "files"
}

func runStdout(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C", "SYSTEMD_PAGER=", "SYSTEMD_COLORS=0")
	var buf bytes.Buffer
	cmd.Stdout = &buf
	err := cmd.Run()
	return buf.String(), err
}

var sdShowProps = "Id,LoadState,UnitFileState,ActiveState,FragmentPath,DropInPaths,User," +
	"ExecCondition,ExecStartPre,ExecStart,ExecStartPost,ExecReload,ExecStop,ExecStopPost"

// systemctlUnits asks the running systemd for every service unit.
func systemctlUnits() ([]unitInfo, bool) {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return nil, false
	}
	if fi, err := os.Stat("/run/systemd/system"); err != nil || !fi.IsDir() {
		return nil, false // systemd is not PID 1
	}
	names := map[string]bool{}
	if out, err := runStdout("systemctl", "list-unit-files", "--type=service", "--no-legend", "--no-pager"); err == nil {
		for _, l := range strings.Split(out, "\n") {
			if f := strings.Fields(l); len(f) > 0 {
				names[f[0]] = true
			}
		}
	}
	if out, err := runStdout("systemctl", "list-units", "--type=service", "--all", "--no-legend", "--no-pager", "--plain"); err == nil {
		for _, l := range strings.Split(out, "\n") {
			if f := strings.Fields(strings.TrimLeft(l, "●* ")); len(f) > 0 {
				names[f[0]] = true
			}
		}
	}
	var list []string
	for n := range names {
		if strings.HasSuffix(n, ".service") && !strings.HasSuffix(n, "@.service") {
			list = append(list, n)
		}
	}
	if len(list) == 0 {
		return nil, false
	}
	sort.Strings(list)
	var units []unitInfo
	for i := 0; i < len(list); i += 150 {
		end := i + 150
		if end > len(list) {
			end = len(list)
		}
		args := append([]string{"show", "--no-pager", "-p", sdShowProps, "--"}, list[i:end]...)
		out, err := runStdout("systemctl", args...)
		if err != nil && out == "" {
			return nil, false
		}
		units = append(units, parseSystemctlShow(out)...)
	}
	return units, true
}

var reShowCmd = regexp.MustCompile(`\{\s*path=([^;]*);\s*argv\[\]=([^;]*);`)

// parseSystemctlShow parses `systemctl show -p …` output (blocks separated
// by blank lines).
func parseSystemctlShow(out string) []unitInfo {
	var units []unitInfo
	var cur *unitInfo
	flush := func() {
		if cur != nil && cur.Name != "" {
			units = append(units, *cur)
		}
		cur = nil
	}
	for _, l := range strings.Split(out, "\n") {
		if strings.TrimSpace(l) == "" {
			flush()
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		if cur == nil {
			cur = &unitInfo{}
		}
		switch k {
		case "Id":
			cur.Name = v
		case "LoadState":
			cur.LoadState = v
		case "UnitFileState":
			cur.UnitFileState = v
		case "ActiveState":
			cur.ActiveState = v
		case "FragmentPath":
			cur.Fragment = v
		case "DropInPaths":
			cur.DropIns = strings.Fields(v)
		case "User":
			cur.User = v
		default:
			if strings.HasPrefix(k, "Exec") {
				for _, m := range reShowCmd.FindAllStringSubmatch(v, -1) {
					cur.Execs = append(cur.Execs, execCmd{Path: strings.TrimSpace(m[1]), Argv: strings.Fields(m[2])})
				}
			}
		}
	}
	flush()
	return units
}

var reExecLine = regexp.MustCompile(`^(Exec(?:Condition|StartPre|Start|StartPost|Reload|Stop|StopPost))\s*=\s*(.*)$`)

// unitsFromFiles resolves service units from unit files the way systemd does:
// the first directory in precedence order wins, a symlink to /dev/null (or an
// empty file) masks the unit, and <name>.d/*.conf drop-ins from every
// directory are applied in file-name order.
func unitsFromFiles(dirs []string) []unitInfo {
	frag := map[string]string{}
	var names []string
	for _, d := range dirs {
		entries, _ := os.ReadDir(d)
		for _, e := range entries {
			n := e.Name()
			if !strings.HasSuffix(n, ".service") || strings.HasSuffix(n, "@.service") || e.IsDir() {
				continue
			}
			if _, ok := frag[n]; ok {
				continue
			}
			frag[n] = filepath.Join(d, n)
			names = append(names, n)
		}
	}
	sort.Strings(names)
	var units []unitInfo
	for _, n := range names {
		u := unitInfo{Name: n, LoadState: "loaded"}
		p := frag[n]
		real, err := filepath.EvalSymlinks(p)
		if err != nil {
			continue
		}
		if fi, err := os.Stat(real); real == "/dev/null" || (err == nil && fi.Size() == 0) {
			u.LoadState, u.Fragment = "masked", "/dev/null"
			units = append(units, u)
			continue
		}
		u.Fragment = real
		dropins := map[string]string{}
		for _, d := range dirs {
			ms, _ := filepath.Glob(filepath.Join(d, n+".d", "*.conf"))
			for _, m := range ms {
				if _, ok := dropins[filepath.Base(m)]; !ok {
					dropins[filepath.Base(m)] = m
				}
			}
		}
		var keys []string
		for k := range dropins {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		files := []string{real}
		for _, k := range keys {
			u.DropIns = append(u.DropIns, dropins[k])
			files = append(files, dropins[k])
		}
		execs := map[string][]execCmd{}
		var order []string
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				continue
			}
			for _, l := range joinContinuations(string(b)) {
				l = strings.TrimSpace(l)
				if strings.HasPrefix(l, "User=") {
					u.User = strings.TrimSpace(strings.TrimPrefix(l, "User="))
				}
				m := reExecLine.FindStringSubmatch(l)
				if m == nil {
					continue
				}
				if _, ok := execs[m[1]]; !ok {
					order = append(order, m[1])
				}
				if strings.TrimSpace(m[2]) == "" { // "ExecStart=" resets the list
					execs[m[1]] = []execCmd{}
					continue
				}
				if c, ok := parseExecLine(m[2]); ok {
					execs[m[1]] = append(execs[m[1]], c)
				}
			}
		}
		for _, k := range order {
			u.Execs = append(u.Execs, execs[k]...)
		}
		units = append(units, u)
	}
	return units
}

func joinContinuations(txt string) []string {
	var out []string
	var cur strings.Builder
	for _, l := range strings.Split(txt, "\n") {
		t := strings.TrimRight(l, " \t\r")
		if strings.HasSuffix(t, "\\") {
			cur.WriteString(strings.TrimSuffix(t, "\\") + " ")
			continue
		}
		cur.WriteString(t)
		out = append(out, cur.String())
		cur.Reset()
	}
	return out
}

// parseExecLine parses one Exec*= value: special prefixes (-@:+!), then a
// command line with shell-like quoting. With "@" the second word is argv[0].
func parseExecLine(v string) (execCmd, bool) {
	v = strings.TrimSpace(v)
	at := false
	for len(v) > 0 && strings.ContainsRune("-@:+!|", rune(v[0])) {
		if v[0] == '@' {
			at = true
		}
		v = v[1:]
	}
	words := splitQuoted(v)
	if len(words) == 0 {
		return execCmd{}, false
	}
	c := execCmd{Path: words[0]}
	if at && len(words) > 1 {
		c.Argv = words[1:]
	} else {
		c.Argv = words
	}
	return c, true
}

func splitQuoted(s string) []string {
	var out []string
	var cur strings.Builder
	var q rune
	in := false
	for _, r := range s {
		switch {
		case q != 0:
			if r == q {
				q = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			q, in = r, true
		case r == ' ' || r == '\t':
			if in || cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
				in = false
			}
		default:
			cur.WriteRune(r)
			in = true
		}
	}
	if in || cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}
