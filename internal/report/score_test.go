package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"aurorlinux/internal/engine"
	"aurorlinux/internal/graph"
)

func fnd(id, sev string, st engine.Status) engine.Finding {
	return engine.Finding{ID: id, Title: id, Severity: sev, Status: st, Category: "privesc"}
}

func TestScoreWithoutCritical(t *testing.T) {
	r := Build("t", Host{}, time.Now(), 0, []engine.Finding{
		fnd("A", "high", engine.Pass), fnd("B", "medium", engine.Fail), fnd("C", "low", engine.Pass)})
	if r.ScoreCap != nil || r.Score != r.ScoreRaw || r.Score <= CriticalCap {
		t.Fatalf("no critical ⇒ no cap: score=%d raw=%d cap=%+v", r.Score, r.ScoreRaw, r.ScoreCap)
	}
	b, _ := json.Marshal(r)
	if bytes.Contains(b, []byte(`"score_cap"`)) || !bytes.Contains(b, []byte(`"score_raw"`)) {
		t.Fatalf("JSON: score_raw always, score_cap only when capped: %s", b[:200])
	}
}

func TestScoreWithCritical(t *testing.T) {
	fs := []engine.Finding{fnd("PE-SYSD-001", "critical", engine.Fail)}
	for i := 0; i < 40; i++ {
		fs = append(fs, fnd("P"+string(rune('A'+i%26))+string(rune('a'+i/26)), "high", engine.Pass))
	}
	r := Build("t", Host{}, time.Now(), 0, fs)
	if r.Score != CriticalCap || r.ScoreRaw <= CriticalCap || r.Grade != "F" {
		t.Fatalf("critical fail ⇒ capped at %d with raw kept: score=%d raw=%d grade=%s", CriticalCap, r.Score, r.ScoreRaw, r.Grade)
	}
	if r.ScoreCap == nil || r.ScoreCap.Value != CriticalCap || len(r.ScoreCap.Findings) != 1 ||
		r.ScoreCap.Findings[0] != "PE-SYSD-001" || r.ScoreCap.Reason == "" {
		t.Fatalf("score_cap must name the cause: %+v", r.ScoreCap)
	}
	hp := filepath.Join(t.TempDir(), "r.html")
	if err := WriteHTML(r, hp); err != nil {
		t.Fatal(err)
	}
	if h, _ := os.ReadFile(hp); !strings.Contains(string(h), "PE-SYSD-001") || !strings.Contains(string(h), r.CapNote()[:10]) {
		t.Fatalf("HTML must show the cap note")
	}
	var m map[string]any
	b, _ := json.Marshal(r)
	json.Unmarshal(b, &m)
	sc, _ := m["score_cap"].(map[string]any)
	if sc == nil || sc["value"] == nil || sc["reason"] == nil || sc["findings"] == nil {
		t.Fatalf("JSON score_cap fields missing: %v", m["score_cap"])
	}
}

func TestCriticalBelowCapIsNotReportedAsCapped(t *testing.T) {
	r := Build("t", Host{}, time.Now(), 0, []engine.Finding{fnd("X", "critical", engine.Fail), fnd("Y", "low", engine.Pass)})
	if r.ScoreCap != nil || r.Score != r.ScoreRaw {
		t.Fatalf("raw already below cap ⇒ no cap note: %+v", r.ScoreCap)
	}
}

// exposedLine matches a path line tagged EXPOSED (not the legend).
var exposedLine = regexp.MustCompile(`\(\d+ steps?\)\s+\[ EXPOSED \]`)

func samplePaths() []graph.Path {
	return []graph.Path{
		{Starts: []string{"user:user01"}, Target: "root", Hops: []graph.Hop{{From: "user:user01", To: "root", Via: "member of lxd", Check: "PE-GRP-001"}}},
		{Starts: []string{"user:alice"}, Target: "root", Possible: true,
			Hops: []graph.Hop{{From: "user:alice", To: "root", Via: "kernel CVE", Check: "PE-CVE-001", Possible: true}}},
	}
}

func TestConditionalPathIsNotExposedAndDoesNotCap(t *testing.T) {
	r := Build("t", Host{}, time.Now(), 0, []engine.Finding{fnd("PE-CVE-001", "high", engine.Fail), fnd("Z", "low", engine.Pass)})
	r.SetGraph(samplePaths()[1:])
	if r.GraphStats.Exposed != 0 || r.GraphStats.Conditional != 1 || r.ScoreCap != nil {
		t.Fatalf("conditional path: exposed must be 0 and no cap: %+v cap=%+v", r.GraphStats, r.ScoreCap)
	}
	var b bytes.Buffer
	WriteAI(&b, r, AIOptions{})
	if exposedLine.MatchString(b.String()) || !strings.Contains(b.String(), "[ CHECK NEEDED ]") {
		t.Fatalf("conditional path must be shown as CHECK NEEDED, not EXPOSED:\n%s", b.String())
	}
}

func TestPathCountsConsistentAcrossOutputs(t *testing.T) {
	r := Build("t", Host{}, time.Now(), 0, []engine.Finding{
		fnd("PE-GRP-001", "high", engine.Fail), fnd("PE-CVE-001", "high", engine.Fail), fnd("Z", "low", engine.Pass)})
	r.Findings[0].Offensive.Privesc = true
	r.SetGraph(samplePaths())
	want := GraphStats{Total: 2, Exposed: 1, Conditional: 1}
	if r.GraphStats != want {
		t.Fatalf("stats %+v", r.GraphStats)
	}
	dir := t.TempDir()
	logp, datp := filepath.Join(dir, "a.log"), filepath.Join(dir, "a.dat")
	if err := WriteLog(r, logp, GroupSections(r.Findings)); err != nil {
		t.Fatal(err)
	}
	if err := WriteDat(r, datp, GroupSections(r.Findings)); err != nil {
		t.Fatal(err)
	}
	logb, _ := os.ReadFile(logp)
	datb, _ := os.ReadFile(datp)
	var ai, con bytes.Buffer
	WriteAI(&ai, r, AIOptions{})
	LynisOptions{}.Results(&con, r)
	js, _ := json.Marshal(r)

	checks := map[string]*regexp.Regexp{
		"log":     regexp.MustCompile(`Attack paths\s+: 2 \(exposed 1, conditional 1\)`),
		"dat":     regexp.MustCompile(`(?s)attack_paths_total=2.*attack_paths_exposed=1.*attack_paths_conditional=1`),
		"ai":      regexp.MustCompile(`Attack paths to root:\*\* 2 \(1 exposed, 1 conditional\)`),
		"console": regexp.MustCompile(`Attack paths\s+: 2 \(1 exposed, 1 conditional\)`),
		"json":    regexp.MustCompile(`"attack_graph_summary":\{"total":2,"exposed":1,"conditional":1\}`),
	}
	outs := map[string]string{"log": string(logb), "dat": string(datb), "ai": ai.String(), "console": con.String(), "json": string(js)}
	for k, re := range checks {
		if !re.MatchString(outs[k]) {
			t.Errorf("%s: path count missing or inconsistent (%s)\n%s", k, re, outs[k])
		}
	}
	if !strings.Contains(string(logb), "Result: FAIL [PE-GRP-001] (severity high)") {
		t.Errorf("log Result lines must carry the test ID")
	}
	if len(exposedLine.FindAllString(ai.String(), -1)) != 1 {
		t.Errorf("exactly one path must be EXPOSED in ia.md")
	}
}
