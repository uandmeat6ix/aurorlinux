package facts

import (
	"math/bits"
	"os"
	"regexp"
	"strings"
	"syscall"

	"aurorlinux/internal/i18n"
)

// Container returns the container runtime we are running in ("" on a host).
func (s *Store) Container() string {
	r := s.cached("container", func() Result {
		if s.OS != "linux" {
			return Result{}
		}
		kind := ""
		switch {
		case exists("/.dockerenv"):
			kind = "docker"
		case exists("/run/.containerenv"):
			kind = "podman"
		default:
			cg := readSys("/proc/1/cgroup")
			for _, k := range []string{"kubepods", "docker", "containerd", "libpod", "lxc"} {
				if strings.Contains(cg, k) {
					kind = k
					break
				}
			}
			if kind == "" {
				if env, err := os.ReadFile("/proc/1/environ"); err == nil {
					if m := regexp.MustCompile(`container=([a-z]+)`).FindSubmatch(env); m != nil {
						kind = string(m[1])
					}
				}
			}
		}
		return Result{Found: kind != "", Values: []string{kind}}
	})
	if !r.Found {
		return ""
	}
	return r.Values[0]
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

var reBlockDev = regexp.MustCompile(`^/dev/(sd|vd|xvd|nvme|mapper/|md|dm-|hd|mmcblk)`)

func (s *Store) probeContainer() Result {
	if s.OS != "linux" {
		return Result{Skip: SkipNotApplicable}
	}
	kind := s.Container()
	if kind == "" {
		return Result{Skip: "not_container"}
	}
	var v []string
	status := readSys("/proc/self/status")
	eff := parseCapHex(firstMatch(`(?m)^CapEff:\s*([0-9a-f]+)`, status))
	if eff&(1<<21) != 0 && bits.OnesCount64(eff) >= 30 {
		v = append(v, i18n.T("ct_priv", kind))
	} else if d := CapList(eff, true); len(d) > 0 {
		v = append(v, i18n.T("ct_caps", strings.Join(d, ",")))
	}
	for _, p := range runtimeSockets {
		if exists(p) && syscall.Access(p, accessW) == nil {
			v = append(v, i18n.T("ct_sock", p))
		}
	}
	cgroupRW := false
	for _, l := range strings.Split(readSys("/proc/self/mountinfo"), "\n") {
		parts := strings.SplitN(l, " - ", 2)
		if len(parts) != 2 {
			continue
		}
		f, g := strings.Fields(parts[0]), strings.Fields(parts[1])
		if len(f) < 6 || len(g) < 2 {
			continue
		}
		mp, opts, fstype, src := f[4], f[5], g[0], g[1]
		rw := strings.HasPrefix(opts, "rw")
		if fstype == "cgroup" && rw {
			cgroupRW = true
		}
		if rw && reBlockDev.MatchString(src) && mp != "/etc/hosts" && mp != "/etc/hostname" && mp != "/etc/resolv.conf" {
			v = append(v, i18n.T("ct_mount", src, mp))
		}
	}
	if cgroupRW {
		v = append(v, i18n.T("ct_cgroup"))
	}
	if syscall.Access("/proc/sys/kernel/core_pattern", accessW) == nil {
		v = append(v, i18n.T("ct_core"))
	}
	if tok := "/var/run/secrets/kubernetes.io/serviceaccount/token"; syscall.Access(tok, accessR) == nil {
		v = append(v, i18n.T("ct_k8s", tok))
	}
	if strings.Contains(status, "Seccomp:\t0") {
		v = append(v, i18n.T("ct_seccomp"))
	}
	for _, e := range v {
		if e == i18n.T("ct_seccomp") { // hardening gap, not an escape by itself
			continue
		}
		s.addEdge(Edge{From: s.MeNode(), To: NodeHost, Via: i18n.T("ge_escape"), Evidence: e, Source: "probe:container",
			Possible: strings.Contains(e, "Kubernetes")})
	}
	return Result{Found: true, Values: dedupeKeep(v)}
}
