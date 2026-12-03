package facts

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"aurorlinux/internal/i18n"
)

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

var shellBuiltins = map[string]bool{"cd": true, "test": true, "[": true, "echo": true, "true": true,
	"false": true, "exit": true, "export": true, "set": true, "source": true, ".": true, "if": true,
	"then": true, "fi": true, "for": true, "do": true, "done": true, "while": true, "[[": true}

var (
	reCronEnv  = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$`)
	reCronWild = regexp.MustCompile(`\b(tar|chown|chmod|rsync|zip|7z)\b`)
)

// cronJob is a parsed crontab entry.
type cronJob struct {
	User string
	Cmd  string
	Path []string
}

// parseCrontab parses crontab text. system=true means lines carry a user field.
func parseCrontab(text string, system bool, owner string) []cronJob {
	path := []string{"/usr/bin", "/bin"}
	var jobs []cronJob
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if m := reCronEnv.FindStringSubmatch(l); m != nil && !strings.ContainsAny(m[1], " \t") {
			if m[1] == "PATH" {
				path = strings.Split(strings.Trim(m[2], `"'`), ":")
			}
			continue
		}
		f := strings.Fields(l)
		skip := 5
		if strings.HasPrefix(f[0], "@") {
			skip = 1
		}
		user := owner
		if system {
			if len(f) < skip+2 {
				continue
			}
			user, f = f[skip], f[skip+1:]
		} else {
			if len(f) < skip+1 {
				continue
			}
			f = f[skip:]
		}
		jobs = append(jobs, cronJob{User: user, Cmd: strings.Join(f, " "), Path: path})
	}
	return jobs
}

func (s *Store) probeCron() Result {
	var v []string
	me := s.Identity().Name
	files := expand(Source{Paths: []string{"/etc/crontab", "/etc/cron.d/*", "/var/spool/cron/crontabs/*",
		"/var/spool/cron/*", "/usr/lib/cron/tabs/*"}})
	for _, f := range files {
		fi, err := os.Stat(f)
		if err != nil || fi.IsDir() {
			continue
		}
		if w, n := s.writer(f); w != "" {
			v = append(v, i18n.T("cr_tab", f, w))
			s.addEdge(Edge{From: n, To: NodeRoot, Via: i18n.T("ge_crontab", f), Source: "probe:cron"})
		}
		txt, err := s.readFile(f)
		if err != nil {
			continue
		}
		system := f == "/etc/crontab" || strings.HasPrefix(f, "/etc/cron.d/")
		for _, j := range parseCrontab(txt, system, filepath.Base(f)) {
			if s.IsRoot && j.User != "root" { // root lens: escalation targets root jobs
				continue
			}
			if !s.IsRoot && j.User == me {
				continue
			}
			for _, p := range absPaths(j.Cmd) {
				if m, n := s.ModifiableBy(p); m != "" {
					v = append(v, i18n.T("cr_job", f, j.User, m))
					s.addEdge(Edge{From: n, To: UserNode(j.User), Via: i18n.T("ge_cron", p, j.User), Evidence: m, Source: "probe:cron"})
				}
			}
			first := strings.Fields(j.Cmd)[0]
			if !strings.HasPrefix(first, "/") && !shellBuiltins[first] {
				for _, d := range j.Path {
					if w, n := s.writer(d); w != "" {
						v = append(v, i18n.T("cr_path", f, j.User, first, d, w))
						s.addEdge(Edge{From: n, To: UserNode(j.User), Via: i18n.T("ge_cronpath", first, d), Source: "probe:cron"})
						break
					}
				}
			}
			if strings.Contains(j.Cmd, "*") && reCronWild.MatchString(j.Cmd) {
				v = append(v, i18n.T("cr_wild", f, j.User, clip(j.Cmd, 80)))
			}
		}
	}
	for _, d := range []string{"/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly",
		"/etc/cron.d", "/etc/periodic/daily", "/etc/periodic/weekly", "/etc/periodic/monthly"} {
		if w, n := s.writer(d); w != "" {
			v = append(v, i18n.T("cr_dir", d, w))
			s.addEdge(Edge{From: n, To: NodeRoot, Via: i18n.T("ge_crondir", d), Source: "probe:cron"})
		}
		entries, _ := os.ReadDir(d)
		for _, e := range entries {
			p := filepath.Join(d, e.Name())
			if !e.IsDir() {
				if w, n := s.writer(p); w != "" {
					v = append(v, i18n.T("cr_part", p, w))
					s.addEdge(Edge{From: n, To: NodeRoot, Via: i18n.T("ge_crondir", p), Source: "probe:cron"})
				}
			}
		}
	}
	return Result{Found: true, Values: dedupeKeep(v)}
}

var reExec = regexp.MustCompile(`^(Exec(?:Start|StartPre|StartPost|Reload|Stop|StopPost|Condition))=(.*)$`)

func (s *Store) probeSystemd() Result {
	if s.OS != "linux" {
		return Result{Skip: SkipNotApplicable}
	}
	var v []string
	seen := map[string]bool{}
	for _, d := range []string{"/etc/systemd/system", "/run/systemd/system", "/lib/systemd/system",
		"/usr/lib/systemd/system", "/usr/local/lib/systemd/system"} {
		if w, n := s.writer(d); w != "" {
			v = append(v, i18n.T("sd_dir", d, w))
			s.addEdge(Edge{From: n, To: NodeRoot, Via: i18n.T("ge_sddir", d), Source: "probe:systemd"})
		}
		filepath.WalkDir(d, func(p string, de os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if de.IsDir() && strings.Count(strings.TrimPrefix(p, d), "/") > 1 {
				return filepath.SkipDir
			}
			ext := filepath.Ext(p)
			if de.IsDir() || (ext != ".service" && ext != ".timer" && ext != ".socket" && ext != ".path") {
				return nil
			}
			real, err := filepath.EvalSymlinks(p)
			if err != nil || real == "/dev/null" || seen[real] {
				return nil
			}
			seen[real] = true
			if w, n := s.writer(real); w != "" {
				v = append(v, i18n.T("sd_unit", real, w))
				s.addEdge(Edge{From: n, To: NodeRoot, Via: i18n.T("ge_unit", filepath.Base(real)), Source: "probe:systemd"})
			}
			if ext != ".service" {
				return nil
			}
			txt, err := s.readFile(real)
			if err != nil {
				return nil
			}
			user := ""
			var execs []string
			for _, l := range strings.Split(txt, "\n") {
				l = strings.TrimSpace(l)
				if strings.HasPrefix(l, "User=") {
					user = strings.TrimSpace(strings.TrimPrefix(l, "User="))
				}
				if m := reExec.FindStringSubmatch(l); m != nil {
					execs = append(execs, strings.TrimLeft(m[2], "-@+!:"))
				}
			}
			if user != "" && user != "root" && user != "0" {
				return nil
			}
			for _, e := range execs {
				for _, bin := range absPaths(e) {
					if m, n := s.ModifiableBy(bin); m != "" {
						v = append(v, i18n.T("sd_exec", filepath.Base(real), m))
						s.addEdge(Edge{From: n, To: NodeRoot, Via: i18n.T("ge_service", filepath.Base(real), bin), Evidence: m, Source: "probe:systemd"})
					}
				}
			}
			return nil
		})
	}
	return Result{Found: true, Values: dedupeKeep(v)}
}

func plistValue(path, key, format string) string {
	out, err := Run("plutil", "-extract", key, format, "-o", "-", path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

func (s *Store) probeLaunchd() Result {
	if s.OS != "darwin" {
		return Result{Skip: SkipNotApplicable}
	}
	var v []string
	d := "/Library/LaunchDaemons"
	if w, n := s.writer(d); w != "" {
		v = append(v, i18n.T("ld_dir", d, w))
		s.addEdge(Edge{From: n, To: NodeRoot, Via: i18n.T("ge_lddir"), Source: "probe:launchd"})
	}
	entries, _ := os.ReadDir(d)
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".plist") {
			continue
		}
		p := filepath.Join(d, e.Name())
		if w, n := s.writer(p); w != "" {
			v = append(v, i18n.T("ld_plist", p, w))
			s.addEdge(Edge{From: n, To: NodeRoot, Via: i18n.T("ge_unit", e.Name()), Source: "probe:launchd"})
		}
		if u := plistValue(p, "UserName", "raw"); u != "" && u != "root" {
			continue
		}
		cmd := plistValue(p, "Program", "raw") + " " + plistValue(p, "ProgramArguments", "json")
		for _, bin := range absPaths(strings.NewReplacer("[", " ", "]", " ", ",", " ").Replace(cmd)) {
			if m, n := s.ModifiableBy(bin); m != "" {
				v = append(v, i18n.T("ld_exec", e.Name(), m))
				s.addEdge(Edge{From: n, To: NodeRoot, Via: i18n.T("ge_service", e.Name(), bin), Evidence: m, Source: "probe:launchd"})
			}
		}
	}
	return Result{Found: true, Values: dedupeKeep(v)}
}

func (s *Store) probePath() Result {
	cands := []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin", "/snap/bin"}
	cands = append(cands, s.securePath()...)
	if txt, err := s.readFile("/etc/environment"); err == nil {
		if m := regexp.MustCompile(`(?m)^PATH="?([^"\n]+)`).FindStringSubmatch(txt); m != nil {
			cands = append(cands, strings.Split(m[1], ":")...)
		}
	}
	var v []string
	seen := map[string]bool{}
	for _, d := range cands {
		d = filepath.Clean(strings.TrimSpace(d))
		real, err := filepath.EvalSymlinks(d)
		if err != nil || seen[real] {
			continue
		}
		seen[real] = true
		if w, n := s.writer(real); w != "" {
			v = append(v, i18n.T("ph_dir", d, w))
			s.addEdge(Edge{From: n, To: NodeRoot, Via: i18n.T("ge_path", d), Source: "probe:path_hijack", Possible: true})
		}
	}
	return Result{Found: true, Values: v}
}

var criticalWrite = []string{"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/sudoers",
	"/etc/sudoers.d", "/etc/crontab", "/etc/cron.d", "/etc/ld.so.preload", "/etc/ld.so.conf",
	"/etc/ld.so.conf.d", "/etc/profile", "/etc/profile.d", "/etc/bash.bashrc", "/etc/bashrc", "/etc/zshenv",
	"/etc/zprofile", "/etc/environment", "/etc/pam.d", "/etc/security", "/etc/init.d", "/etc/rc.local",
	"/etc/systemd/system", "/etc/ssh/sshd_config", "/etc/polkit-1", "/etc/exports", "/etc/hosts",
	"/root", "/root/.ssh", "/root/.ssh/authorized_keys", "/root/.bashrc", "/root/.profile",
	"/var/root/.ssh", "/Library/LaunchDaemons", "/etc/periodic", "/usr/lib/systemd/system"}

var criticalRead = []string{"/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/master.passwd",
	"/root/.ssh/id_rsa", "/root/.ssh/id_ed25519", "/root/.ssh/id_ecdsa", "/root/.bash_history"}

func (s *Store) probeCriticalFiles() Result {
	var v []string
	seen := map[string]bool{}
	for _, p := range criticalWrite {
		real, err := filepath.EvalSymlinks(p)
		if err != nil || seen[real] {
			continue
		}
		seen[real] = true
		if w, n := s.writer(real); w != "" {
			v = append(v, i18n.T("cf_write", p, w))
			s.addEdge(Edge{From: n, To: NodeRoot, Via: i18n.T("ge_critw", p), Source: "probe:critical_files",
				Possible: p == "/etc/hosts" || p == "/etc/exports"})
		}
	}
	for _, p := range criticalRead {
		fi, err := os.Stat(p)
		if err != nil || fi.IsDir() {
			continue
		}
		if s.exposedRead(p, fi) {
			who := i18n.T("ev_you", s.Identity().Name)
			if s.IsRoot {
				who = i18n.T("ev_everyone")
			}
			v = append(v, i18n.T("cf_read", p, who))
			s.addEdge(Edge{From: s.readerNode(), To: NodeRoot, Via: i18n.T("ge_critr", p), Source: "probe:critical_files",
				Possible: !strings.Contains(p, "/.ssh/")})
		}
	}
	return Result{Found: true, Values: v}
}

func (s *Store) probeRootProcs() Result {
	if s.OS != "linux" {
		return Result{Skip: SkipNotApplicable}
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return Result{Err: err}
	}
	var v []string
	seen := map[string]bool{}
	for _, e := range entries {
		pid := e.Name()
		if pid[0] < '0' || pid[0] > '9' {
			continue
		}
		st, err := os.ReadFile("/proc/" + pid + "/status")
		if err != nil || !regexp.MustCompile(`(?m)^Uid:\s+0\s`).Match(st) {
			continue
		}
		raw, _ := os.ReadFile("/proc/" + pid + "/cmdline")
		args := strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")
		if len(args) == 0 || args[0] == "" {
			continue
		}
		first := strings.TrimRight(strings.Fields(args[0])[0], ":")
		cands := []string{first}
		if len(args) > 1 && strings.HasPrefix(args[1], "/") &&
			(gtfoInterp.MatchString(filepath.Base(first)) || regexp.MustCompile(`\.(sh|py|pl|rb|php|jar|js)$`).MatchString(args[1])) {
			cands = append(cands, args[1])
		}
		for _, p := range cands {
			if !strings.HasPrefix(p, "/") || seen[p] {
				continue
			}
			seen[p] = true
			if m, n := s.ModifiableBy(p); m != "" {
				v = append(v, i18n.T("rp", pid, filepath.Base(first), m))
				s.addEdge(Edge{From: n, To: NodeRoot, Via: i18n.T("ge_proc", filepath.Base(first), p), Evidence: m,
					Source: "probe:root_processes", Possible: true})
			}
		}
	}
	return Result{Found: true, Values: v}
}

func (s *Store) probeNFS() Result {
	if s.OS != "linux" {
		return Result{Skip: SkipNotApplicable}
	}
	txt, err := s.readFile("/etc/exports")
	if err != nil {
		return Result{Found: true}
	}
	var v []string
	for _, l := range strings.Split(txt, "\n") {
		l = strings.TrimSpace(l)
		if l != "" && !strings.HasPrefix(l, "#") && strings.Contains(l, "no_root_squash") {
			v = append(v, i18n.T("nfs", clip(l, 120)))
		}
	}
	return Result{Found: true, Values: v}
}

// Groups whose membership is (near) root-equivalent or exposes secrets.
var riskyGroups = []string{"docker", "lxd", "lxc", "libvirt", "disk", "microk8s", "shadow", "adm", "video", "root"}

func (s *Store) probeGroups() Result {
	if s.OS != "linux" {
		return Result{Skip: SkipNotApplicable}
	}
	var v []string
	for _, g := range riskyGroups {
		switch g {
		case "adm", "video":
			continue // information exposure, not a direct path
		case "shadow":
			s.addEdge(Edge{From: GroupNode(g), To: NodeRoot, Via: i18n.T("ge_shadow"), Source: "probe:groups", Possible: true})
		case "root":
			continue
		default:
			s.addEdge(Edge{From: GroupNode(g), To: NodeRoot, Via: i18n.T("gh_" + g), Source: "probe:groups"})
		}
	}
	if !s.IsRoot {
		mine := map[string]bool{}
		for _, g := range s.Identity().Groups {
			mine[g] = true
		}
		for _, g := range riskyGroups {
			if mine[g] {
				v = append(v, i18n.T("gr_member", s.Identity().Name, g, i18n.T("gh_"+g)))
			}
		}
		return Result{Found: true, Values: v}
	}
	members := groupMembers(s)
	for _, g := range riskyGroups {
		var us []string
		for _, u := range members[g] {
			if u != "root" {
				us = append(us, u)
			}
		}
		if len(us) > 0 {
			v = append(v, i18n.T("gr_member", strings.Join(us, ", "), g, i18n.T("gh_"+g)))
		}
	}
	return Result{Found: true, Values: v}
}

// groupMembers merges supplementary (/etc/group) and primary (/etc/passwd) members.
func groupMembers(s *Store) map[string][]string {
	out := map[string][]string{}
	gidName := map[string]string{}
	if txt, err := s.readFile("/etc/group"); err == nil {
		for _, l := range strings.Split(txt, "\n") {
			f := strings.Split(l, ":")
			if len(f) != 4 {
				continue
			}
			gidName[f[2]] = f[0]
			for _, m := range strings.Split(f[3], ",") {
				if m = strings.TrimSpace(m); m != "" {
					out[f[0]] = append(out[f[0]], m)
				}
			}
		}
	}
	if txt, err := s.readFile("/etc/passwd"); err == nil {
		for _, l := range strings.Split(txt, "\n") {
			f := strings.Split(l, ":")
			if len(f) >= 4 {
				if g, ok := gidName[f[3]]; ok {
					out[g] = append(out[g], f[0])
				}
			}
		}
	}
	for g := range out {
		out[g] = dedupeKeep(out[g])
	}
	return out
}

var runtimeSockets = []string{"/var/run/docker.sock", "/run/docker.sock", "/run/containerd/containerd.sock",
	"/run/podman/podman.sock", "/var/run/crio/crio.sock", "/run/k3s/containerd/containerd.sock",
	"/var/snap/lxd/common/lxd/unix.socket", "/var/lib/lxd/unix.socket"}

func (s *Store) probeSockets() Result {
	if s.OS != "linux" {
		return Result{Skip: SkipNotApplicable}
	}
	var v []string
	seen := map[string]bool{}
	for _, p := range runtimeSockets {
		real, err := filepath.EvalSymlinks(p)
		if err != nil || seen[real] {
			continue
		}
		seen[real] = true
		fi, err := os.Stat(real)
		if err != nil {
			continue
		}
		who := ""
		if !s.IsRoot {
			if syscall.Access(real, accessW) == nil {
				who = i18n.T("ev_you", s.Identity().Name)
			}
		} else if st := statT(fi); st != nil {
			// Group access is reported by the groups probe (docker/lxd members).
			m := fi.Mode().Perm()
			if m&0o002 != 0 {
				who = i18n.T("ev_everyone")
			} else if m&0o200 != 0 && st.Uid != 0 {
				who = i18n.T("ev_user", userName(st.Uid))
			}
		}
		if who != "" {
			v = append(v, i18n.T("sock", p, who))
			from := s.MeNode()
			if s.IsRoot {
				if w, n := s.writer(real); w != "" {
					from = n
				}
			}
			s.addEdge(Edge{From: from, To: NodeRoot, Via: i18n.T("ge_sock", p), Source: "probe:runtime_sockets"})
		}
	}
	return Result{Found: true, Values: v}
}
