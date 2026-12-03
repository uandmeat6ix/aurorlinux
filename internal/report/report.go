// Package report builds the audit report (score, attack paths, compliance,
// drift) and renders it as text, JSON, HTML or a remediation script.
package report

import (
	"encoding/json"
	"math"
	"os"
	"runtime"
	"sort"
	"strings"
	"time"

	"aurorlinux/internal/engine"
	"aurorlinux/internal/facts"
	"aurorlinux/internal/graph"
	"aurorlinux/internal/i18n"
)

type Host struct {
	Hostname  string   `json:"hostname"`
	OS        string   `json:"os"`
	Platform  string   `json:"platform"`
	Kernel    string   `json:"kernel"`
	Arch      string   `json:"arch"`
	IsRoot    bool     `json:"is_root"`
	User      string   `json:"user"`
	UID       int      `json:"uid"`
	Groups    []string `json:"groups,omitempty"`
	Container string   `json:"container,omitempty"`
}

// Lens describes from whose point of view privilege escalation was assessed.
func (h Host) Lens() string {
	if h.IsRoot {
		return i18n.T("lens_root")
	}
	return i18n.T("lens_user", h.User, h.UID)
}

type Summary struct {
	Total          int            `json:"total"`
	Pass           int            `json:"pass"`
	Fail           int            `json:"fail"`
	Skip           int            `json:"skip"`
	Error          int            `json:"error"`
	FailBySeverity map[string]int `json:"fail_by_severity"`
}

type ComplianceRow struct {
	Framework string   `json:"framework"`
	Control   string   `json:"control"`
	Failing   []string `json:"failing"`
	Passing   int      `json:"passing"`
}

type Drift struct {
	Baseline string   `json:"baseline"`
	NewFails []string `json:"new_failures"`
	Fixed    []string `json:"fixed"`
}

type Report struct {
	Tool        string           `json:"tool"`
	Version     string           `json:"version"`
	Lang        string           `json:"lang"`
	Host        Host             `json:"host"`
	Started     time.Time        `json:"started"`
	DurationMS  int64            `json:"duration_ms"`
	Score       int              `json:"score"`
	ScoreRaw    int              `json:"score_raw"`           // weighted score before any cap
	ScoreCap    *ScoreCap        `json:"score_cap,omitempty"` // set only when a cap lowered the score
	Grade       string           `json:"grade"`
	Summary     Summary          `json:"summary"`
	AttackPaths []engine.Finding `json:"attack_paths"`
	Compliance  []ComplianceRow  `json:"compliance"`
	Drift       *Drift           `json:"drift,omitempty"`
	Components  Components       `json:"components"`
	Graph       []graph.Path     `json:"graph"`
	GraphStats  GraphStats       `json:"attack_graph_summary"`
	Findings    []engine.Finding `json:"findings"`
}

// ScoreCap explains why the hardening index is lower than the weighted score.
type ScoreCap struct {
	Value    int      `json:"value"`
	Reason   string   `json:"reason"`
	Findings []string `json:"findings"`
}

// CriticalCap is the highest index a host with a failed critical check can
// get: one critical finding means a direct route to compromise, whatever the
// rest of the configuration looks like (intentional, offensive-aware scoring).
const CriticalCap = 59

// GraphStats is the single source of truth for attack-path counts.
//   - Exposed: every hop is direct (confirmed by the evidence).
//   - Conditional: at least one hop depends on a condition (kernel/package
//     version, password reuse, a service restart…) and needs verification.
//
// Conditional paths are shown as [ CHECK ], never as [ EXPOSED ].
type GraphStats struct {
	Total       int `json:"total"`
	Exposed     int `json:"exposed"`
	Conditional int `json:"conditional"`
}

// CapNote is "raw 77 → 59 (capped: …: PE-SYSD-001)" or "" when not capped.
func (r *Report) CapNote() string {
	if r.ScoreCap == nil {
		return ""
	}
	return i18n.T("cap_note", r.ScoreRaw, r.ScoreCap.Value, r.ScoreCap.Reason, strings.Join(r.ScoreCap.Findings, ", "))
}

// PathsNote is "2 (2 exposed, 0 conditional)".
func (r *Report) PathsNote() string {
	g := r.GraphStats
	return i18n.T("paths_note", g.Total, g.Exposed, g.Conditional)
}

// SetGraph stores the attack paths and their counts.
func (r *Report) SetGraph(paths []graph.Path) {
	r.Graph = paths
	r.GraphStats = GraphStats{Total: len(paths)}
	for _, p := range paths {
		if p.Possible {
			r.GraphStats.Conditional++
		} else {
			r.GraphStats.Exposed++
		}
	}
}

var statusOrder = map[engine.Status]int{engine.Fail: 0, engine.Error: 1, engine.Skip: 2, engine.Pass: 3}

var FrameworkNames = map[string]string{
	"iso27001":  "ISO/IEC 27001:2022",
	"nist80053": "NIST SP 800-53",
	"nistcsf":   "NIST CSF 2.0",
	"cis":       "CIS",
}

// Build assembles the report from evaluated findings.
func Build(version string, host Host, started time.Time, dur time.Duration, fs []engine.Finding) *Report {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if statusOrder[a.Status] != statusOrder[b.Status] {
			return statusOrder[a.Status] < statusOrder[b.Status]
		}
		if engine.SeverityRank[a.Severity] != engine.SeverityRank[b.Severity] {
			return engine.SeverityRank[a.Severity] > engine.SeverityRank[b.Severity]
		}
		return a.ID < b.ID
	})
	r := &Report{
		Tool: "AurorLinux", Version: version, Lang: i18n.Lang, Host: host,
		Started: started, DurationMS: dur.Milliseconds(), Findings: fs,
		Summary: Summary{FailBySeverity: map[string]int{}},
	}

	var passW, totalW float64
	var criticalFails []string
	ctrl := map[[2]string]*ComplianceRow{}
	for _, f := range fs {
		r.Summary.Total++
		w := float64(engine.SeverityWeight[f.Severity])
		switch f.Status {
		case engine.Pass:
			r.Summary.Pass++
			passW += w
			totalW += w
		case engine.Fail:
			r.Summary.Fail++
			r.Summary.FailBySeverity[f.Severity]++
			totalW += w
			if f.Severity == "critical" {
				criticalFails = append(criticalFails, f.ID)
			}
			if f.Offensive.Any() {
				r.AttackPaths = append(r.AttackPaths, f)
			}
		case engine.Skip:
			r.Summary.Skip++
		case engine.Error:
			r.Summary.Error++
		}
		if f.Status != engine.Pass && f.Status != engine.Fail {
			continue
		}
		for fw, controls := range f.Compliance {
			for _, c := range controls {
				k := [2]string{fw, c}
				row := ctrl[k]
				if row == nil {
					row = &ComplianceRow{Framework: fw, Control: c}
					ctrl[k] = row
				}
				if f.Status == engine.Fail {
					row.Failing = append(row.Failing, f.ID)
				} else {
					row.Passing++
				}
			}
		}
	}

	r.Score, r.ScoreCap = Score(passW, totalW, criticalFails)
	r.ScoreRaw = r.Score
	if r.ScoreCap != nil {
		r.ScoreRaw = rawScore(passW, totalW)
	}
	r.Grade = grade(r.Score)

	for _, row := range ctrl {
		if len(row.Failing) > 0 {
			r.Compliance = append(r.Compliance, *row)
		}
	}
	sort.Slice(r.Compliance, func(i, j int) bool {
		a, b := r.Compliance[i], r.Compliance[j]
		if a.Framework != b.Framework {
			return a.Framework < b.Framework
		}
		if len(a.Failing) != len(b.Failing) {
			return len(a.Failing) > len(b.Failing)
		}
		return a.Control < b.Control
	})
	return r
}

func rawScore(passW, totalW float64) int {
	if totalW == 0 {
		return 100
	}
	return int(math.Round(100 * passW / totalW))
}

// Score computes the hardening index: the severity-weighted share of passed
// checks, capped at CriticalCap when any critical check failed. Only failed
// critical checks trigger the cap; attack-graph paths never do.
func Score(passW, totalW float64, criticalFails []string) (int, *ScoreCap) {
	s := rawScore(passW, totalW)
	if len(criticalFails) == 0 || s <= CriticalCap {
		return s, nil
	}
	return CriticalCap, &ScoreCap{Value: CriticalCap, Reason: i18n.T("cap_reason"), Findings: criticalFails}
}

func grade(s int) string {
	switch {
	case s >= 90:
		return "A"
	case s >= 80:
		return "B"
	case s >= 70:
		return "C"
	case s >= 60:
		return "D"
	}
	return "F"
}

// ApplyBaseline compares with a previous JSON report.
func (r *Report) ApplyBaseline(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var prev struct {
		Findings []struct {
			ID     string        `json:"id"`
			Status engine.Status `json:"status"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(b, &prev); err != nil {
		return err
	}
	old := map[string]engine.Status{}
	for _, f := range prev.Findings {
		old[f.ID] = f.Status
	}
	d := &Drift{Baseline: path}
	for _, f := range r.Findings {
		was, ok := old[f.ID]
		if f.Status == engine.Fail && (!ok || was != engine.Fail) {
			d.NewFails = append(d.NewFails, f.ID)
		}
		if f.Status == engine.Pass && ok && was == engine.Fail {
			d.Fixed = append(d.Fixed, f.ID)
		}
	}
	r.Drift = d
	return nil
}

// CollectHost gathers basic host identification.
func CollectHost(st *facts.Store) Host {
	id := st.Identity()
	h := Host{Platform: runtime.GOOS, Arch: runtime.GOARCH, IsRoot: st.IsRoot,
		User: id.Name, UID: id.UID, Groups: id.Groups, Container: st.Container()}
	h.Hostname, _ = os.Hostname()
	if out, err := facts.Run("uname", "-r"); err == nil {
		h.Kernel = strings.TrimSpace(out)
	}
	switch runtime.GOOS {
	case "darwin":
		if out, err := facts.Run("sw_vers", "-productVersion"); err == nil {
			h.OS = "macOS " + strings.TrimSpace(out)
		}
	case "linux":
		if b, err := os.ReadFile("/etc/os-release"); err == nil {
			for _, l := range strings.Split(string(b), "\n") {
				if strings.HasPrefix(l, "PRETTY_NAME=") {
					h.OS = strings.Trim(strings.TrimPrefix(l, "PRETTY_NAME="), `"`)
				}
			}
		}
	}
	if h.OS == "" {
		h.OS = runtime.GOOS
	}
	return h
}

// ReadJSON loads a report previously written with WriteJSON.
func ReadJSON(path string) (*Report, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var r Report
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	// Reports from older versions lack these fields.
	r.SetGraph(r.Graph)
	if r.ScoreRaw == 0 {
		r.ScoreRaw = r.Score
	}
	return &r, nil
}

// WriteJSON writes the report as indented JSON ("-" = stdout).
func WriteJSON(r *Report, path string) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if path == "-" {
		_, err = os.Stdout.Write(b)
		return err
	}
	return os.WriteFile(path, b, 0o600)
}
