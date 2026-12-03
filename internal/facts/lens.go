package facts

import (
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"aurorlinux/internal/i18n"
)

// The "lens" decides from whose point of view privilege-escalation probes look:
//
//   - non-root: "how can THIS user become root?" — uses the kernel's own
//     access(2) check, so groups, ACLs and capabilities are honoured.
//   - root: "what can ANY unprivileged user abuse?" — inspects owners and
//     permission bits for write/read access by non-root principals.

// Identity is the user running the audit.
type Identity struct {
	UID    int      `json:"uid"`
	Name   string   `json:"name"`
	Groups []string `json:"groups"`
}

func (s *Store) Identity() Identity {
	s.idOnce.Do(func() {
		s.id.UID = os.Geteuid()
		if u, err := user.Current(); err == nil {
			s.id.Name = u.Username
			if gids, err := u.GroupIds(); err == nil {
				for _, g := range gids {
					if gr, err := user.LookupGroupId(g); err == nil {
						s.id.Groups = append(s.id.Groups, gr.Name)
					}
				}
			}
		}
		if s.id.Name == "" {
			s.id.Name = strconv.Itoa(s.id.UID)
		}
	})
	return s.id
}

const (
	accessR = 0x4
	accessW = 0x2
)

func userName(uid uint32) string {
	id := strconv.Itoa(int(uid))
	if u, err := user.LookupId(id); err == nil {
		return u.Username
	}
	return id
}

func groupName(gid uint32) string {
	id := strconv.Itoa(int(gid))
	if g, err := user.LookupGroupId(id); err == nil {
		return g.Name
	}
	return id
}

func statT(fi os.FileInfo) *syscall.Stat_t {
	st, _ := fi.Sys().(*syscall.Stat_t)
	return st
}

// Owner returns the user name owning path ("" if unknown).
func Owner(path string) string {
	fi, err := os.Stat(path)
	if err != nil {
		return ""
	}
	if st := statT(fi); st != nil {
		return userName(st.Uid)
	}
	return ""
}

// writer describes who, other than root, can write path, and the graph node
// for that principal ("" = nobody).
func (s *Store) writer(path string) (desc, node string) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", ""
	}
	if !s.IsRoot {
		if syscall.Access(path, accessW) == nil {
			return i18n.T("ev_you", s.Identity().Name), s.MeNode()
		}
		return "", ""
	}
	st := statT(fi)
	if st == nil {
		return "", ""
	}
	m := fi.Mode().Perm()
	switch {
	case m&0o002 != 0:
		return i18n.T("ev_everyone"), NodeEveryone
	case m&0o020 != 0 && st.Gid != 0:
		g := groupName(st.Gid)
		return i18n.T("ev_group", g), GroupNode(g)
	case m&0o200 != 0 && st.Uid != 0:
		u := userName(st.Uid)
		return i18n.T("ev_user", u), UserNode(u)
	}
	return "", ""
}

func (s *Store) writers(path string) string {
	d, _ := s.writer(path)
	return d
}

// ModifiableBy explains how a non-root principal could change what path points
// to (writing the file, or replacing it via a writable non-sticky parent
// directory) and returns that principal's graph node.
func (s *Store) ModifiableBy(path string) (desc, node string) {
	if w, n := s.writer(path); w != "" {
		return i18n.T("ev_writable", path, w), n
	}
	dir := filepath.Dir(path)
	if dir == path || dir == "." {
		return "", ""
	}
	fi, err := os.Stat(dir)
	if err != nil || fi.Mode()&os.ModeSticky != 0 {
		return "", ""
	}
	if w, n := s.writer(dir); w != "" {
		return i18n.T("ev_dir_writable", path, w), n
	}
	return "", ""
}

// Modifiable is ModifiableBy without the node.
func (s *Store) Modifiable(path string) string {
	d, _ := s.ModifiableBy(path)
	return d
}

// readerNode is who gains read access to exposed content in this lens.
func (s *Store) readerNode() string {
	if s.IsRoot {
		return NodeEveryone
	}
	return s.MeNode()
}

// exposedRead reports whether path's content is readable by someone it should
// not be: the current user (non-root lens) or every user (root lens).
func (s *Store) exposedRead(path string, fi os.FileInfo) bool {
	if !s.IsRoot {
		return syscall.Access(path, accessR) == nil
	}
	return fi.Mode().Perm()&0o004 != 0
}

// ownedByMe reports whether the current (non-root) user owns path.
func (s *Store) ownedByMe(fi os.FileInfo) bool {
	st := statT(fi)
	return st != nil && int(st.Uid) == s.Identity().UID
}

// absPaths extracts absolute paths from a command line.
func absPaths(cmd string) []string {
	var out []string
	seen := map[string]bool{}
	for _, f := range strings.FieldsFunc(cmd, func(r rune) bool {
		return r == ' ' || r == '\t' || r == ';' || r == '|' || r == '&' || r == '>' || r == '<' ||
			r == '\'' || r == '"' || r == '`' || r == '(' || r == ')' || r == '='
	}) {
		if strings.HasPrefix(f, "/") && !strings.HasPrefix(f, "/dev/") && !seen[f] {
			seen[f] = true
			out = append(out, filepath.Clean(f))
		}
	}
	return out
}
