// Package facts collects raw system data once (cached, goroutine-safe) so that
// many declarative checks can be evaluated over it without re-reading the system.
package facts

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Source describes where a check reads its value from.
type Source struct {
	Type    string   `yaml:"type" json:"type"`
	Path    string   `yaml:"path,omitempty" json:"path,omitempty"`
	Paths   []string `yaml:"paths,omitempty" json:"paths,omitempty"`
	Key     string   `yaml:"key,omitempty" json:"key,omitempty"`
	Cmd     []string `yaml:"cmd,omitempty" json:"cmd,omitempty"`
	Pattern string   `yaml:"pattern,omitempty" json:"pattern,omitempty"`
	Domain  string   `yaml:"domain,omitempty" json:"domain,omitempty"`
}

// SourceTypes lists the valid source types.
var SourceTypes = map[string]bool{
	"file": true, "file_stat": true, "sysctl": true, "sshd": true, "command": true,
	"defaults": true, "accounts": true, "group_members": true, "suid": true,
	"world_writable": true, "listening": true, "sshd_exposed": true, "probe": true,
}

// Skip reason codes (they are i18n keys).
const (
	SkipRoot          = "needs_root"
	SkipNotInstalled  = "not_installed"
	SkipNotApplicable = "not_applicable"
)

// Result is what a collector returns.
type Result struct {
	Values  []string
	Found   bool
	Skip    string // i18n key when the check cannot be evaluated
	SkipArg string
	Err     error
	// Severity, when set, overrides the check's severity for this result
	// (e.g. a finding that only system accounts can exploit).
	Severity string
}

type entry struct {
	once sync.Once
	res  Result
}

// Store caches collected facts.
type Store struct {
	OS     string
	IsRoot bool

	mu    sync.Mutex
	cache map[string]*entry

	sshdOnce sync.Once
	sshd     map[string]string
	sshdSkip string
	sshdPerm bool

	idOnce sync.Once
	id     Identity

	scanOnce sync.Once
	scan     userlandScan

	sdOnce sync.Once
	sd     sdAnalysis

	edgeMu   sync.Mutex
	edges    []Edge
	edgeSeen map[string]bool
}

func NewStore() *Store {
	// Non-root PATH often lacks sbin dirs where many admin tools live.
	os.Setenv("PATH", os.Getenv("PATH")+":/usr/sbin:/sbin:/usr/local/sbin")
	return &Store{OS: runtime.GOOS, IsRoot: os.Geteuid() == 0, cache: map[string]*entry{}}
}

func (s *Store) cached(key string, fn func() Result) Result {
	s.mu.Lock()
	e, ok := s.cache[key]
	if !ok {
		e = &entry{}
		s.cache[key] = e
	}
	s.mu.Unlock()
	e.once.Do(func() { e.res = fn() })
	return e.res
}

// Collect dispatches to the collector for src.Type.
func (s *Store) Collect(src Source) Result {
	switch src.Type {
	case "file":
		return s.collectFile(src)
	case "file_stat":
		return s.collectStat(src)
	case "sysctl":
		return s.collectSysctl(src.Key)
	case "sshd":
		return s.collectSSHD(src.Key)
	case "command":
		return s.collectCommand(src.Cmd, src.Pattern)
	case "defaults":
		return s.collectDefaults(src)
	case "accounts":
		return s.collectAccounts(src.Key)
	case "group_members":
		return s.collectGroupMembers(src.Key)
	case "suid":
		return s.collectSUID(src.Key)
	case "world_writable":
		return s.collectWorldWritable(src)
	case "listening":
		return s.collectListening()
	case "sshd_exposed":
		return s.collectSSHDExposed()
	case "probe":
		p, ok := probes[src.Key]
		if !ok {
			return Result{Err: fmt.Errorf("unknown probe %q", src.Key)}
		}
		return s.cached("probe:"+src.Key, func() Result { return p(s) })
	}
	return Result{Err: fmt.Errorf("unknown source type %q", src.Type)}
}

// ---------- helpers ----------

var errNotInstalled = errors.New("not installed")

// Run executes a command with a timeout and C locale, returning combined output.
func Run(name string, args ...string) (string, error) {
	if _, err := exec.LookPath(name); err != nil {
		return "", fmt.Errorf("%w: %s", errNotInstalled, name)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.String(), err
}

func (s *Store) readFile(path string) (string, error) {
	r := s.cached("file:"+path, func() Result {
		b, err := os.ReadFile(path)
		if err != nil {
			return Result{Err: err}
		}
		return Result{Found: true, Values: []string{string(b)}}
	})
	if r.Err != nil {
		return "", r.Err
	}
	return r.Values[0], nil
}

// extract applies a multiline regex; each match yields its first non-empty
// capture group, or the whole match when there are no groups.
func extract(text, pattern string) ([]string, error) {
	re, err := regexp.Compile("(?m)" + pattern)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, m := range re.FindAllStringSubmatch(text, -1) {
		v := m[0]
		for _, g := range m[1:] {
			if g != "" {
				v = g
				break
			}
		}
		out = append(out, strings.TrimSpace(v))
	}
	return out, nil
}

func nonEmptyLines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func expand(src Source) []string {
	pats := append([]string{}, src.Paths...)
	if src.Path != "" {
		pats = append([]string{src.Path}, pats...)
	}
	var out []string
	for _, p := range pats {
		m, _ := filepath.Glob(p)
		out = append(out, m...)
	}
	return out
}

// ---------- collectors ----------

func (s *Store) collectFile(src Source) Result {
	paths := expand(src)
	if len(paths) == 0 {
		return Result{}
	}
	var vals []string
	anyRead := false
	for _, p := range paths {
		txt, err := s.readFile(p)
		if err != nil {
			if errors.Is(err, fs.ErrPermission) && !s.IsRoot {
				return Result{Skip: SkipRoot}
			}
			continue
		}
		anyRead = true
		if src.Pattern == "" {
			continue
		}
		v, err := extract(txt, src.Pattern)
		if err != nil {
			return Result{Err: err}
		}
		vals = append(vals, v...)
	}
	if src.Pattern == "" {
		return Result{Found: anyRead}
	}
	return Result{Values: vals, Found: len(vals) > 0}
}

func (s *Store) collectStat(src Source) Result {
	paths := expand(src)
	if len(paths) == 0 {
		return Result{}
	}
	fi, err := os.Stat(paths[0])
	if err != nil {
		return Result{}
	}
	st, _ := fi.Sys().(*syscall.Stat_t)
	switch src.Key {
	case "", "mode":
		return Result{Found: true, Values: []string{fmt.Sprintf("%04o", uint32(fi.Mode().Perm()))}}
	case "owner":
		if st == nil {
			return Result{Skip: SkipNotApplicable}
		}
		id := strconv.Itoa(int(st.Uid))
		if u, err := user.LookupId(id); err == nil {
			id = u.Username
		}
		return Result{Found: true, Values: []string{id}}
	case "group":
		if st == nil {
			return Result{Skip: SkipNotApplicable}
		}
		id := strconv.Itoa(int(st.Gid))
		if g, err := user.LookupGroupId(id); err == nil {
			id = g.Name
		}
		return Result{Found: true, Values: []string{id}}
	}
	return Result{Err: fmt.Errorf("file_stat: unknown key %q", src.Key)}
}

func (s *Store) collectSysctl(key string) Result {
	return s.cached("sysctl:"+key, func() Result {
		if s.OS == "linux" {
			b, err := os.ReadFile("/proc/sys/" + strings.ReplaceAll(key, ".", "/"))
			if err != nil {
				if errors.Is(err, fs.ErrPermission) {
					return Result{Skip: SkipRoot}
				}
				return Result{}
			}
			return Result{Found: true, Values: []string{strings.Join(strings.Fields(string(b)), " ")}}
		}
		out, err := Run("sysctl", "-n", key)
		if err != nil || strings.TrimSpace(out) == "" {
			return Result{}
		}
		return Result{Found: true, Values: []string{strings.TrimSpace(out)}}
	})
}

func (s *Store) collectCommand(cmd []string, pattern string) Result {
	if len(cmd) == 0 {
		return Result{Err: errors.New("command: empty cmd")}
	}
	raw := s.cached("cmd:"+strings.Join(cmd, "\x00"), func() Result {
		out, err := Run(cmd[0], cmd[1:]...)
		if errors.Is(err, errNotInstalled) {
			return Result{Skip: SkipNotInstalled, SkipArg: filepath.Base(cmd[0])}
		}
		// Non-zero exit codes are normal for many status tools; keep output.
		return Result{Found: true, Values: []string{out}}
	})
	if raw.Skip != "" || raw.Err != nil {
		return raw
	}
	if pattern == "" {
		lines := nonEmptyLines(raw.Values[0])
		return Result{Values: lines, Found: len(lines) > 0}
	}
	v, err := extract(raw.Values[0], pattern)
	if err != nil {
		return Result{Err: err}
	}
	return Result{Values: v, Found: len(v) > 0}
}

// defaults reads a macOS preference: `defaults read <domain> <key>`.
func (s *Store) collectDefaults(src Source) Result {
	if s.OS != "darwin" {
		return Result{Skip: SkipNotApplicable}
	}
	return s.cached("defaults:"+src.Domain+"\x00"+src.Key, func() Result {
		out, err := Run("defaults", "read", src.Domain, src.Key)
		if err != nil {
			return Result{} // key/domain absent
		}
		return Result{Found: true, Values: []string{strings.TrimSpace(out)}}
	})
}

// accounts: key "uid0" → non-root accounts with UID 0;
// key "empty_password" → accounts with an empty password hash (Linux, root).
func (s *Store) collectAccounts(key string) Result {
	switch key {
	case "uid0":
		if s.OS == "darwin" {
			out, err := Run("dscl", ".", "-list", "/Users", "UniqueID")
			if err != nil {
				return Result{Err: err}
			}
			var v []string
			for _, l := range nonEmptyLines(out) {
				f := strings.Fields(l)
				if len(f) == 2 && f[1] == "0" && f[0] != "root" {
					v = append(v, f[0])
				}
			}
			return Result{Found: true, Values: v}
		}
		txt, err := s.readFile("/etc/passwd")
		if err != nil {
			return Result{Err: err}
		}
		var v []string
		for _, l := range strings.Split(txt, "\n") {
			f := strings.Split(l, ":")
			if len(f) >= 3 && f[2] == "0" && f[0] != "root" {
				v = append(v, f[0])
			}
		}
		return Result{Found: true, Values: v}
	case "empty_password":
		if s.OS != "linux" {
			return Result{Skip: SkipNotApplicable}
		}
		txt, err := s.readFile("/etc/shadow")
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				return Result{Skip: SkipRoot}
			}
			return Result{Err: err}
		}
		var v []string
		for _, l := range strings.Split(txt, "\n") {
			f := strings.Split(l, ":")
			if len(f) >= 2 && f[0] != "" && f[1] == "" {
				v = append(v, f[0])
			}
		}
		return Result{Found: true, Values: v}
	case "system_shell", "dup_uid":
		// system_shell: accounts with UID 1..999 that still have a login shell.
		// dup_uid: UIDs shared by more than one account.
		if s.OS != "linux" {
			return Result{Skip: SkipNotApplicable}
		}
		txt, err := s.readFile("/etc/passwd")
		if err != nil {
			return Result{Err: err}
		}
		nologin := regexp.MustCompile(`(nologin|/false|/sync|/shutdown|/halt)$`)
		byUID := map[string][]string{}
		var order []string
		var v []string
		for _, l := range strings.Split(txt, "\n") {
			f := strings.Split(l, ":")
			if len(f) < 7 || strings.HasPrefix(l, "#") {
				continue
			}
			if _, ok := byUID[f[2]]; !ok {
				order = append(order, f[2])
			}
			byUID[f[2]] = append(byUID[f[2]], f[0])
			uid, err := strconv.Atoi(f[2])
			shell := strings.TrimSpace(f[6])
			if key == "system_shell" && err == nil && uid > 0 && uid < 1000 && shell != "" && !nologin.MatchString(shell) {
				v = append(v, fmt.Sprintf("%s (uid %d): %s", f[0], uid, shell))
			}
		}
		if key == "dup_uid" {
			for _, u := range order {
				if len(byUID[u]) > 1 {
					v = append(v, fmt.Sprintf("uid %s: %s", u, strings.Join(byUID[u], ", ")))
				}
			}
		}
		return Result{Found: true, Values: v}
	}
	return Result{Err: fmt.Errorf("accounts: unknown key %q", key)}
}

func (s *Store) collectGroupMembers(group string) Result {
	if s.OS == "darwin" {
		out, err := Run("dscl", ".", "-read", "/Groups/"+group, "GroupMembership")
		if err != nil {
			return Result{} // group does not exist
		}
		out = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(out), "GroupMembership:"))
		return Result{Found: true, Values: strings.Fields(out)}
	}
	txt, err := s.readFile("/etc/group")
	if err != nil {
		return Result{Err: err}
	}
	for _, l := range strings.Split(txt, "\n") {
		f := strings.Split(l, ":")
		if len(f) == 4 && f[0] == group {
			var v []string
			for _, m := range strings.Split(f[3], ",") {
				if m = strings.TrimSpace(m); m != "" {
					v = append(v, m)
				}
			}
			return Result{Found: true, Values: v}
		}
	}
	return Result{}
}
