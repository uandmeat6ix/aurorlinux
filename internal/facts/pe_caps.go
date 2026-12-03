package facts

import (
	"fmt"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"

	"aurorlinux/internal/i18n"
)

var capNames = []string{"chown", "dac_override", "dac_read_search", "fowner", "fsetid", "kill",
	"setgid", "setuid", "setpcap", "linux_immutable", "net_bind_service", "net_broadcast",
	"net_admin", "net_raw", "ipc_lock", "ipc_owner", "sys_module", "sys_rawio", "sys_chroot",
	"sys_ptrace", "sys_pacct", "sys_admin", "sys_boot", "sys_nice", "sys_resource", "sys_time",
	"sys_tty_config", "mknod", "lease", "audit_write", "audit_control", "setfcap", "mac_override",
	"mac_admin", "syslog", "wake_alarm", "block_suspend", "audit_read", "perfmon", "bpf",
	"checkpoint_restore"}

// Capabilities that lead to root (directly or via file/process access).
var dangerousCaps = map[string]bool{
	"chown": true, "dac_override": true, "dac_read_search": true, "fowner": true, "setgid": true,
	"setuid": true, "setfcap": true, "sys_module": true, "sys_rawio": true, "sys_ptrace": true,
	"sys_admin": true, "bpf": true,
}

// Binaries that legitimately carry setuid/setgid capabilities.
var capBenign = map[string]bool{"newuidmap": true, "newgidmap": true}

// CapList decodes a capability bitmask into names (exported for container probe/tests).
func CapList(mask uint64, onlyDangerous bool) []string {
	var out []string
	for i, n := range capNames {
		if mask&(1<<uint(i)) != 0 && (!onlyDangerous || dangerousCaps[n]) {
			out = append(out, "cap_"+n)
		}
	}
	return out
}

func (s *Store) probeCaps() Result {
	if s.OS != "linux" {
		return Result{Skip: SkipNotApplicable}
	}
	dirs := []string{"/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin",
		"/usr/libexec", "/opt", "/snap/bin", "/home"}
	var v []string
	seen := map[string]bool{}
	n := 0
	for _, root := range dirs {
		filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if n++; n > walkLimit {
				return filepath.SkipAll
			}
			if !d.Type().IsRegular() || seen[p] {
				return nil
			}
			perm, eff, ok := fileCaps(p)
			if !ok || perm == 0 {
				return nil
			}
			seen[p] = true
			names := CapList(perm, true)
			base := filepath.Base(p)
			if len(names) == 0 || capBenign[base] {
				return nil
			}
			flag := "+p"
			if eff {
				flag = "+ep"
			}
			desc := fmt.Sprintf("%s = %s%s", p, strings.Join(names, ","), flag)
			if isGTFO(base) {
				desc += " ⇒ " + i18n.T("cap_gtfo", base)
			}
			v = append(v, desc)
			sure := isGTFO(base) || strings.Contains(strings.Join(names, ","), "cap_setuid")
			s.addEdge(Edge{From: NodeEveryone, To: NodeRoot, Via: i18n.T("ge_cap", base, strings.Join(names, ",")),
				Evidence: desc, Source: "probe:capabilities", Possible: !sure})
			return nil
		})
	}
	return Result{Found: true, Values: v}
}

// parseCapHex parses a CapEff/CapPrm hex value from /proc/<pid>/status.
func parseCapHex(h string) uint64 {
	v, _ := strconv.ParseUint(strings.TrimSpace(h), 16, 64)
	return v
}
