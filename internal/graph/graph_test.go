package graph

import (
	"reflect"
	"testing"

	"aurorlinux/internal/facts"
)

var src = map[string]string{"probe:cred_files": "PE-CRED-002", "probe:groups": "PE-GRP-001", "suid:gtfobins": "FS-001"}

func principals() []facts.Principal {
	return []facts.Principal{
		{Name: "www-data", UID: 33},
		{Name: "bob", UID: 1000, Groups: []string{"docker"}},
		{Name: "alice", UID: 1001, Groups: []string{"docker"}},
	}
}

// www-data reads bob's password (possible) → bob ∈ docker → root.
// bob and alice share the same chain and must be merged.
func TestMultiHopAndMerge(t *testing.T) {
	edges := []facts.Edge{
		{From: "user:www-data", To: "user:bob", Via: "reuses password of bob", Source: "probe:cred_files", Possible: true},
		{From: "group:docker", To: "root", Via: "docker run -v /:/mnt", Source: "probe:groups"},
	}
	paths := Build(edges, principals(), src, nil)
	if len(paths) != 2 {
		t.Fatalf("want 2 paths, got %d: %+v", len(paths), paths)
	}
	direct := paths[0]
	if direct.Possible || !reflect.DeepEqual(direct.Starts, []string{"user:bob", "user:alice"}) || direct.Steps() != 1 {
		t.Errorf("direct docker path wrong: %+v", direct)
	}
	chain := paths[1]
	if !chain.Possible || chain.Starts[0] != "user:www-data" || chain.Steps() != 2 {
		t.Errorf("www-data chain wrong: %+v", chain)
	}
	if got := chain.Checks(); !reflect.DeepEqual(got, []string{"PE-CRED-002", "PE-GRP-001"}) {
		t.Errorf("checks along path: %v", got)
	}
	// hop order: www-data → bob → (member) docker → root
	want := []string{"user:bob", "group:docker", "root"}
	for i, h := range chain.Hops {
		if h.To != want[i] {
			t.Errorf("hop %d to %s, want %s", i, h.To, want[i])
		}
	}
}

// A path available to any local user collapses per-user duplicates.
func TestEveryoneCollapses(t *testing.T) {
	edges := []facts.Edge{
		{From: "everyone", To: "root", Via: "runs SUID find", Source: "suid:gtfobins"},
		{From: "group:docker", To: "root", Via: "docker run -v /:/mnt", Source: "probe:groups"},
	}
	paths := Build(edges, principals(), src, nil)
	if len(paths) != 1 || paths[0].Starts[0] != facts.NodeEveryone || paths[0].Checks()[0] != "FS-001" {
		t.Fatalf("want a single 'any local user' path, got %+v", paths)
	}
}

// Direct hops are preferred over cheaper-looking possible ones.
func TestPrefersDirect(t *testing.T) {
	edges := []facts.Edge{
		{From: "everyone", To: "root", Via: "CVE-2021-4034", Source: "probe:cve", Possible: true},
		{From: "user:bob", To: "root", Via: "sudo find", Source: "probe:sudo_vectors"},
	}
	paths := Build(edges, []facts.Principal{{Name: "bob", UID: 1000}}, src, nil)
	var bob *Path
	for i := range paths {
		if paths[i].Starts[0] == "user:bob" {
			bob = &paths[i]
		}
	}
	if bob == nil || bob.Possible || bob.Hops[0].Via != "sudo find" {
		t.Fatalf("bob should get the direct sudo path: %+v", paths)
	}
}

func TestNoPath(t *testing.T) {
	if p := Build(nil, principals(), src, nil); len(p) != 0 {
		t.Errorf("expected no paths, got %+v", p)
	}
}
