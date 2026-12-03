package facts

import (
	"io/fs"

	"aurorlinux/internal/i18n"
	"path/filepath"
	"regexp"
	"sort"
)

// SUID binaries that GTFOBins documents as usable to read files, spawn a
// root shell or otherwise abuse when the setuid bit is set.
var gtfoSUID = map[string]bool{
	"aria2c": true, "ash": true, "awk": true, "base32": true, "base64": true, "bash": true,
	"busybox": true, "cat": true, "chmod": true, "chown": true, "cp": true, "csh": true,
	"curl": true, "cut": true, "dash": true, "date": true, "dd": true, "diff": true,
	"docker": true, "ed": true, "emacs": true, "env": true, "expand": true, "expect": true,
	"file": true, "find": true, "flock": true, "fmt": true, "fold": true, "gawk": true,
	"gdb": true, "gimp": true, "grep": true, "head": true, "hexdump": true, "install": true,
	"ionice": true, "ip": true, "jq": true, "ksh": true, "less": true, "ln": true,
	"logsave": true, "make": true, "mawk": true, "more": true, "mv": true, "nano": true,
	"nawk": true, "nice": true, "nl": true, "nmap": true, "nohup": true, "od": true,
	"openssl": true, "paste": true, "pico": true, "pr": true, "readelf": true, "rlwrap": true,
	"rsync": true, "run-parts": true, "rview": true, "rvim": true, "sed": true, "setarch": true,
	"sh": true, "socat": true, "sort": true, "split": true, "start-stop-daemon": true,
	"stdbuf": true, "strace": true, "strings": true, "tac": true, "tail": true, "tar": true,
	"taskset": true, "tclsh": true, "tee": true, "time": true, "timeout": true, "ul": true,
	"unexpand": true, "uniq": true, "unshare": true, "view": true, "vi": true, "vim": true,
	"watch": true, "wget": true, "xargs": true, "xxd": true, "xz": true, "zip": true,
	"zsh": true, "zsoelim": true,
}

// Interpreters with version suffixes (python3.11, perl5.36, php8.2, ...).
var gtfoInterp = regexp.MustCompile(`^(python|perl|php|ruby|lua|node|tclsh|vim?)[0-9.]*$`)

var suidDirs = []string{"/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin",
	"/usr/local/sbin", "/usr/libexec", "/usr/lib", "/opt", "/snap/bin"}

const walkLimit = 300000

// collectSUID: key "gtfobins" (default) → abusable SUID binaries; "all" → every SUID file.
func (s *Store) collectSUID(key string) Result {
	all := s.cached("suid:all", func() Result {
		seen := map[string]bool{}
		n := 0
		for _, root := range suidDirs {
			filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
				if err != nil {
					return nil
				}
				if n++; n > walkLimit {
					return filepath.SkipAll
				}
				if d.Type()&fs.ModeSymlink != 0 || d.IsDir() {
					return nil
				}
				info, err := d.Info()
				if err == nil && info.Mode()&fs.ModeSetuid != 0 {
					seen[p] = true
				}
				return nil
			})
		}
		v := make([]string, 0, len(seen))
		for p := range seen {
			v = append(v, p)
		}
		sort.Strings(v)
		return Result{Found: true, Values: v}
	})
	if key == "all" {
		return all
	}
	var v []string
	for _, p := range all.Values {
		b := filepath.Base(p)
		if gtfoSUID[b] || gtfoInterp.MatchString(b) {
			v = append(v, p)
			s.addEdge(Edge{From: NodeEveryone, To: NodeRoot, Via: i18n.T("ge_suid", b), Evidence: p, Source: "suid:gtfobins"})
		}
	}
	return Result{Found: true, Values: v}
}

// collectWorldWritable lists world-writable files, and world-writable
// directories without the sticky bit, under src.Path (default /etc).
func (s *Store) collectWorldWritable(src Source) Result {
	root := src.Path
	if root == "" {
		root = "/etc"
	}
	return s.cached("ww:"+root, func() Result {
		var v []string
		n := 0
		filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if n++; n > walkLimit {
				return filepath.SkipAll
			}
			if d.Type()&fs.ModeSymlink != 0 {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return nil
			}
			m := info.Mode()
			if m.Perm()&0o002 == 0 {
				return nil
			}
			if m.IsDir() && m&fs.ModeSticky != 0 {
				return nil
			}
			if m.IsRegular() || m.IsDir() {
				v = append(v, p)
			}
			return nil
		})
		return Result{Found: true, Values: v}
	})
}
