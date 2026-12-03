package facts

import (
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
)

// collectListening returns listening TCP sockets normalized as:
//
//	ALL:<port>    bound to every interface (0.0.0.0 / :: / *)
//	LOCAL:<port>  bound to loopback only
//	<ip>:<port>   bound to a specific address
func (s *Store) collectListening() Result {
	return s.cached("listening", func() Result {
		var v []string
		switch s.OS {
		case "linux":
			v = append(parseProcNet("/proc/net/tcp"), parseProcNet("/proc/net/tcp6")...)
		case "darwin":
			out, err := Run("netstat", "-an", "-p", "tcp")
			if err != nil && out == "" {
				return Result{Err: err}
			}
			for _, l := range strings.Split(out, "\n") {
				f := strings.Fields(l)
				if len(f) < 6 || f[5] != "LISTEN" || !strings.HasPrefix(f[0], "tcp") {
					continue
				}
				i := strings.LastIndex(f[3], ".")
				if i < 0 {
					continue
				}
				host, port := f[3][:i], f[3][i+1:]
				p, err := strconv.Atoi(port)
				if err != nil {
					continue
				}
				if host == "*" {
					v = append(v, fmt.Sprintf("ALL:%d", p))
					continue
				}
				if j := strings.Index(host, "%"); j >= 0 {
					host = host[:j]
				}
				v = append(v, normalize(net.ParseIP(host), p))
			}
		default:
			return Result{Skip: SkipNotApplicable}
		}
		return Result{Found: true, Values: dedupe(v)}
	})
}

func parseProcNet(path string) []string {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []string
	lines := strings.Split(string(b), "\n")
	for _, l := range lines[1:] {
		f := strings.Fields(l)
		if len(f) < 4 || f[3] != "0A" { // 0A = LISTEN
			continue
		}
		hp := strings.Split(f[1], ":")
		if len(hp) != 2 {
			continue
		}
		port, err := strconv.ParseUint(hp[1], 16, 32)
		if err != nil {
			continue
		}
		out = append(out, normalize(decodeHexIP(hp[0]), int(port)))
	}
	return out
}

// /proc/net stores addresses as little-endian 32-bit words.
func decodeHexIP(h string) net.IP {
	b, err := hex.DecodeString(h)
	if err != nil || len(b)%4 != 0 {
		return nil
	}
	for i := 0; i+4 <= len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	return net.IP(b)
}

func normalize(ip net.IP, port int) string {
	switch {
	case ip == nil:
		return fmt.Sprintf("?:%d", port)
	case ip.IsUnspecified():
		return fmt.Sprintf("ALL:%d", port)
	case ip.IsLoopback():
		return fmt.Sprintf("LOCAL:%d", port)
	}
	return fmt.Sprintf("%s:%d", ip, port)
}

func dedupe(in []string) []string {
	m := map[string]bool{}
	var out []string
	for _, v := range in {
		if !m[v] {
			m[v] = true
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}
