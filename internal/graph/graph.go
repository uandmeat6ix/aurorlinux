// Package graph chains attack edges into shortest paths to root — a
// "BloodHound for Linux hosts". Edges come from the probes (facts.Edge);
// principals (users and their groups) are the start points.
package graph

import (
	"sort"
	"strings"

	"aurorlinux/internal/facts"
)

// Hop is one step of a path.
type Hop struct {
	From       string `json:"from"`
	To         string `json:"to"`
	Via        string `json:"via"`
	Evidence   string `json:"evidence,omitempty"`
	Check      string `json:"check,omitempty"`
	Possible   bool   `json:"possible,omitempty"`
	Membership bool   `json:"membership,omitempty"` // "user ∈ group" / "user is a local user"
}

// Path is a shortest route from one or more principals to a target.
type Path struct {
	Starts   []string `json:"starts"`
	Target   string   `json:"target"` // "root" or "host"
	Hops     []Hop    `json:"hops"`
	Cost     int      `json:"cost"`
	Possible bool     `json:"possible"` // at least one hop depends on a condition
}

// Steps counts the real attack hops (memberships are free).
func (p Path) Steps() int {
	n := 0
	for _, h := range p.Hops {
		if !h.Membership {
			n++
		}
	}
	return n
}

// Checks returns the check IDs along the path, in order.
func (p Path) Checks() []string {
	var out []string
	seen := map[string]bool{}
	for _, h := range p.Hops {
		if h.Check != "" && !seen[h.Check] {
			seen[h.Check] = true
			out = append(out, h.Check)
		}
	}
	return out
}

const (
	costMember   = 0
	costDirect   = 1
	costPossible = 3
	maxPaths     = 25
)

func cost(h Hop) int {
	switch {
	case h.Membership:
		return costMember
	case h.Possible:
		return costPossible
	}
	return costDirect
}

// Build computes the attack paths.
//   - sourceToCheck maps an edge source ("probe:cron") to its check ID.
//   - groupsOf resolves groups of users reached mid-path (may be nil).
func Build(edges []facts.Edge, principals []facts.Principal, sourceToCheck map[string]string,
	groupsOf func(string) []string) []Path {

	adj := map[string][]Hop{}
	seenEdge := map[string]bool{}
	add := func(h Hop) {
		k := h.From + "\x00" + h.To + "\x00" + h.Via
		if h.From == h.To || seenEdge[k] {
			return
		}
		seenEdge[k] = true
		adj[h.From] = append(adj[h.From], h)
	}
	for _, e := range edges {
		add(Hop{From: e.From, To: e.To, Via: e.Via, Evidence: e.Evidence, Check: sourceToCheck[e.Source], Possible: e.Possible})
	}
	memberships := func(user string, groups []string) {
		add(Hop{From: user, To: facts.NodeEveryone, Membership: true})
		for _, g := range groups {
			add(Hop{From: user, To: facts.GroupNode(g), Membership: true})
		}
	}
	var starts []string
	known := map[string]bool{}
	for _, p := range principals {
		u := facts.UserNode(p.Name)
		if u == facts.NodeRoot || known[u] {
			continue
		}
		known[u] = true
		starts = append(starts, u)
		memberships(u, p.Groups)
	}
	// Users reached mid-path (e.g. via a readable SSH key) inherit their own memberships.
	for _, e := range edges {
		if strings.HasPrefix(e.To, "user:") && !known[e.To] {
			known[e.To] = true
			var gs []string
			if groupsOf != nil {
				gs = groupsOf(strings.TrimPrefix(e.To, "user:"))
			}
			memberships(e.To, gs)
		}
	}
	for k := range adj { // deterministic exploration
		sort.SliceStable(adj[k], func(i, j int) bool { return adj[k][i].To+adj[k][i].Via < adj[k][j].To+adj[k][j].Via })
	}

	best := func(start string) (Path, bool) {
		dist := map[string]int{start: 0}
		prev := map[string]Hop{}
		done := map[string]bool{}
		for {
			cur, cd := "", -1
			for n, d := range dist {
				if !done[n] && (cd < 0 || d < cd || d == cd && n < cur) {
					cur, cd = n, d
				}
			}
			if cd < 0 {
				return Path{}, false
			}
			if cur == facts.NodeRoot || cur == facts.NodeHost {
				var hops []Hop
				for n := cur; n != start; n = prev[n].From {
					hops = append([]Hop{prev[n]}, hops...)
				}
				p := Path{Starts: []string{start}, Target: cur, Hops: hops, Cost: cd}
				for _, h := range hops {
					p.Possible = p.Possible || h.Possible
				}
				return p, true
			}
			done[cur] = true
			for _, h := range adj[cur] {
				nd := cd + cost(h)
				if d, ok := dist[h.To]; !ok || nd < d {
					dist[h.To] = nd
					prev[h.To] = h
				}
			}
		}
	}

	var out []Path
	everyone, anyone := best(facts.NodeEveryone)
	if anyone {
		everyone.Starts = []string{facts.NodeEveryone}
		out = append(out, everyone)
	}
	bySig := map[string]int{}
	for _, s := range starts {
		p, ok := best(s)
		if !ok {
			continue
		}
		// Already explained by the "any local user" path.
		if anyone && len(p.Hops) > 0 && p.Hops[0].To == facts.NodeEveryone && p.Cost >= everyone.Cost {
			continue
		}
		// Merge users that share the same chain after their first membership hop.
		sig := signature(p)
		if i, ok := bySig[sig]; ok {
			out[i].Starts = append(out[i].Starts, s)
			continue
		}
		bySig[sig] = len(out)
		out = append(out, p)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Possible != b.Possible {
			return !a.Possible
		}
		if a.Cost != b.Cost {
			return a.Cost < b.Cost
		}
		return len(a.Starts) > len(b.Starts)
	})
	if len(out) > maxPaths {
		out = out[:maxPaths]
	}
	return out
}

func signature(p Path) string {
	hops := p.Hops
	if len(hops) > 0 && hops[0].Membership {
		hops = hops[1:]
	} else {
		return p.Starts[0] + "|" + join(hops)
	}
	return p.Hops[0].To + "|" + join(hops)
}

func join(hs []Hop) string {
	var b strings.Builder
	for _, h := range hs {
		b.WriteString(h.To + ">" + h.Via + ";")
	}
	return b.String()
}
