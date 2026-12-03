package facts

import (
	"os/user"
	"strconv"
	"strings"
)

// Attack-graph primitives. Probes emit edges "From can become/act as To, via
// Via"; the graph engine chains them into shortest paths to root.
//
// Nodes: "user:<name>", "group:<name>", "everyone" (any local user),
// "root", and "host" (escape from a container to its host).
const (
	NodeEveryone = "everyone"
	NodeRoot     = "root"
	NodeHost     = "host"
)

func UserNode(n string) string {
	if n == "root" || n == "0" {
		return NodeRoot
	}
	return "user:" + n
}

func GroupNode(n string) string { return "group:" + n }

// RunAsNode maps a sudo Runas spec to a node.
func RunAsNode(runas string) string {
	r := strings.ToLower(runas)
	if r == "" || strings.Contains(r, "all") || strings.Contains(r, "root") || strings.Contains(r, "#0") {
		return NodeRoot
	}
	return UserNode(strings.Fields(strings.Split(runas, ":")[0])[0])
}

// Edge is one attack step.
type Edge struct {
	From     string `json:"from"`
	To       string `json:"to"`
	Via      string `json:"via"`
	Evidence string `json:"evidence,omitempty"`
	Source   string `json:"source"`             // "probe:<key>" or "suid:gtfobins" (maps to a check ID)
	Possible bool   `json:"possible,omitempty"` // needs a condition (version match, password reuse, cracking)
}

// Principal is a local account with its groups (graph start points).
type Principal struct {
	Name   string   `json:"name"`
	UID    int      `json:"uid"`
	Groups []string `json:"groups,omitempty"`
}

// MeNode is the graph node of the user running the audit.
func (s *Store) MeNode() string { return UserNode(s.Identity().Name) }

func (s *Store) addEdge(e Edge) {
	if e.From == "" || e.To == "" || e.From == e.To {
		return
	}
	s.edgeMu.Lock()
	defer s.edgeMu.Unlock()
	if s.edgeSeen == nil {
		s.edgeSeen = map[string]bool{}
	}
	k := e.From + "\x00" + e.To + "\x00" + e.Via
	if s.edgeSeen[k] {
		return
	}
	s.edgeSeen[k] = true
	s.edges = append(s.edges, e)
}

// Edges returns every edge emitted so far (call after all checks finished).
func (s *Store) Edges() []Edge {
	s.edgeMu.Lock()
	defer s.edgeMu.Unlock()
	return append([]Edge(nil), s.edges...)
}

// Principals returns the graph start points: the current user (non-root
// lens) or every local account (root lens).
func (s *Store) Principals() []Principal {
	if !s.IsRoot {
		id := s.Identity()
		return []Principal{{Name: id.Name, UID: id.UID, Groups: id.Groups}}
	}
	var out []Principal
	switch s.OS {
	case "linux":
		members := groupMembers(s)
		byUser := map[string][]string{}
		for g, us := range members {
			for _, u := range us {
				byUser[u] = append(byUser[u], g)
			}
		}
		txt, err := s.readFile("/etc/passwd")
		if err != nil {
			return nil
		}
		for _, l := range strings.Split(txt, "\n") {
			f := strings.Split(l, ":")
			if len(f) < 7 {
				continue
			}
			uid, _ := strconv.Atoi(f[2])
			if uid == 0 {
				continue
			}
			out = append(out, Principal{Name: f[0], UID: uid, Groups: byUser[f[0]]})
		}
	case "darwin":
		list, err := Run("dscl", ".", "-list", "/Users", "UniqueID")
		if err != nil {
			return nil
		}
		for _, l := range nonEmptyLines(list) {
			f := strings.Fields(l)
			if len(f) != 2 {
				continue
			}
			uid, _ := strconv.Atoi(f[1])
			if uid < 500 && f[0] != "_www" {
				continue
			}
			gs, _ := Run("id", "-Gn", f[0])
			out = append(out, Principal{Name: f[0], UID: uid, Groups: strings.Fields(gs)})
		}
	}
	return out
}

// GroupsOf resolves a user's group names (used for users reached mid-path).
func GroupsOf(name string) []string {
	u, err := user.Lookup(name)
	if err != nil {
		return nil
	}
	ids, err := u.GroupIds()
	if err != nil {
		return nil
	}
	var out []string
	for _, id := range ids {
		if g, err := user.LookupGroupId(id); err == nil {
			out = append(out, g.Name)
		}
	}
	return out
}
