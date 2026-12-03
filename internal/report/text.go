package report

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"aurorlinux/internal/engine"
	"aurorlinux/internal/i18n"
)

type palette struct{ reset, bold, dim, red, green, yellow, blue, magenta, cyan string }

func colors(on bool) palette {
	if !on {
		return palette{}
	}
	return palette{"\033[0m", "\033[1m", "\033[2m", "\033[31m", "\033[32m", "\033[33m", "\033[34m", "\033[35m", "\033[36m"}
}

func (p palette) sev(s string) string {
	switch s {
	case "critical":
		return p.bold + p.magenta
	case "high":
		return p.red
	case "medium":
		return p.yellow
	case "low":
		return p.blue
	}
	return p.dim
}

func (p palette) status(s engine.Status) string {
	switch s {
	case engine.Pass:
		return p.green
	case engine.Fail:
		return p.red
	case engine.Error:
		return p.magenta
	}
	return p.dim
}

// TextOptions controls console/file rendering.
type TextOptions struct {
	Color   bool
	Verbose bool // include passed checks
	Detail  bool // full block per finding: description, MITRE, compliance, script, references
	Total   int  // when >0 and != len(findings), prints a "filtered" note
}

// Header prints the banner before checks run.
func Header(w io.Writer, version string, h Host, n, workers int, color bool) {
	p := colors(color)
	banner(w, p, version, h)
	fmt.Fprintf(w, "  %s%s%s\n\n", p.dim, i18n.T("running", n, workers), p.reset)
}

func banner(w io.Writer, p palette, version string, h Host) {
	fmt.Fprintf(w, "\n%s%s  AurorLinux %s%s  %s%s%s\n", p.bold, p.cyan, version, p.reset, p.dim, i18n.T("subtitle"), p.reset)
	fmt.Fprintf(w, "  %s: %s   %s: %s (%s/%s)   %s: %s\n", i18n.T("host"), h.Hostname, i18n.T("os"), h.OS, h.Platform, h.Arch, i18n.T("kernel"), h.Kernel)
	user := p.green + i18n.T("root") + p.reset
	if !h.IsRoot {
		user = p.yellow + i18n.T("nonroot") + p.reset
	}
	fmt.Fprintf(w, "  %s: %s\n", i18n.T("user"), user)
	fmt.Fprintf(w, "  %s: %s%s%s\n", i18n.T("lens"), p.bold, h.Lens(), p.reset)
	if h.Container != "" {
		fmt.Fprintf(w, "  %s: %s%s%s\n", i18n.T("container"), p.yellow, h.Container, p.reset)
	}
}

// SavedHeader prints the banner for a report rendered after the fact (file / show).
func SavedHeader(w io.Writer, r *Report, color bool) {
	p := colors(color)
	banner(w, p, r.Version, r.Host)
	fmt.Fprintf(w, "  %s%s%s\n\n", p.dim, i18n.T("report_of", r.Host.Hostname, r.Host.OS, r.Started.Format("2006-01-02 15:04")), p.reset)
}

func section(w io.Writer, p palette, title string) {
	fmt.Fprintf(w, "\n%s%s── %s %s%s\n", p.bold, p.cyan, title, strings.Repeat("─", max(0, 70-len([]rune(title)))), p.reset)
}

func tags(p palette, o engine.Offensive) string {
	var t []string
	if o.Privesc {
		t = append(t, p.red+"["+i18n.T("privesc")+"]"+p.reset)
	}
	if o.Lateral {
		t = append(t, p.yellow+"["+i18n.T("lateral")+"]"+p.reset)
	}
	if o.Persistence {
		t = append(t, p.magenta+"["+i18n.T("persistence")+"]"+p.reset)
	}
	return strings.Join(t, " ")
}

func sevLabel(p palette, s string) string {
	return fmt.Sprintf("%s%-9s%s", p.sev(s), strings.ToUpper(i18n.T(s)), p.reset)
}

const ind = "         "

func field(w io.Writer, p palette, color, label, value string) {
	if value == "" {
		return
	}
	fmt.Fprintf(w, "%s%s%s:%s %s\n", ind, color, label, p.reset, strings.ReplaceAll(value, "\n", "\n"+ind+"  "))
}

func complianceLine(c map[string][]string) string {
	var keys []string
	for k := range c {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		name := FrameworkNames[k]
		if name == "" {
			name = k
		}
		parts = append(parts, name+" "+strings.Join(c[k], ", "))
	}
	return strings.Join(parts, " · ")
}

func findingBlock(w io.Writer, p palette, f engine.Finding, detail bool) {
	fmt.Fprintf(w, "  %s%-7s%s %s %s%-8s%s %s  %s\n", p.status(f.Status), i18n.T(string(f.Status)), p.reset,
		sevLabel(p, f.Severity), p.bold, f.ID, p.reset, f.Title, tags(p, f.Offensive))
	if f.Status == engine.Pass && !detail {
		return
	}
	if detail && f.Description != "" {
		fmt.Fprintf(w, "%s%s\n", ind, f.Description)
	}
	field(w, p, p.dim, i18n.T("reason"), f.Reason)
	if len(f.Evidence) > 0 {
		if detail && len(f.Evidence) > 1 {
			fmt.Fprintf(w, "%s%s%s:%s\n", ind, p.dim, i18n.T("evidence"), p.reset)
			for _, e := range f.Evidence {
				fmt.Fprintf(w, "%s  - %s\n", ind, e)
			}
		} else if len(f.Evidence) == 1 {
			field(w, p, p.dim, i18n.T("evidence"), f.Evidence[0])
		} else {
			// Compact view: one per line, at most 3; the rest via `show -id`.
			fmt.Fprintf(w, "%s%s%s:%s\n", ind, p.dim, i18n.T("evidence"), p.reset)
			for i, e := range f.Evidence {
				if i == 3 {
					fmt.Fprintf(w, "%s  %s%s%s\n", ind, p.dim, i18n.T("ev_more", len(f.Evidence)-3, f.ID), p.reset)
					break
				}
				fmt.Fprintf(w, "%s  - %s\n", ind, e)
			}
		}
	}
	if detail {
		if len(f.Offensive.Mitre) > 0 || f.Offensive.Note.String() != "" {
			field(w, p, p.dim, i18n.T("mitre"), strings.TrimSpace(strings.Join(f.Offensive.Mitre, ", ")+"  "+f.Offensive.Note.String()))
		}
		field(w, p, p.dim, i18n.T("compliance_s"), complianceLine(f.Compliance))
	}
	// Recommendation + script + references, as one unit.
	if f.Status == engine.Fail {
		field(w, p, p.green, i18n.T("fix"), f.Remediation)
		if detail && strings.TrimSpace(f.Script) != "" {
			fmt.Fprintf(w, "%s%s%s:%s\n", ind, p.green, i18n.T("script_s"), p.reset)
			for _, l := range strings.Split(strings.TrimSpace(f.Script), "\n") {
				fmt.Fprintf(w, "%s  │ %s\n", ind, l)
			}
		}
	}
	if f.Status == engine.Fail || detail {
		refsBlock(w, p, f.References, detail)
	}
	if detail {
		fmt.Fprintln(w)
	}
}

// refsBlock prints numbered references. The compact view shows only the
// check's own documentation; the detailed view adds MITRE/NIST links.
func refsBlock(w io.Writer, p palette, refs []engine.Ref, detail bool) {
	var shown []engine.Ref
	hidden := 0
	for _, r := range refs {
		if detail || r.Kind == "doc" || r.Kind == "" {
			shown = append(shown, r)
		} else {
			hidden++
		}
	}
	if len(shown) == 0 {
		return
	}
	fmt.Fprintf(w, "%s%s%s:%s\n", ind, p.cyan, i18n.T("refs_s"), p.reset)
	for i, r := range shown {
		fmt.Fprintf(w, "%s  [%d] %s — %s%s%s\n", ind, i+1, r.Label(), p.dim, r.URL, p.reset)
	}
	if hidden > 0 {
		fmt.Fprintf(w, "%s  %s%s%s\n", ind, p.dim, i18n.T("refs_more", hidden), p.reset)
	}
}

// Text renders the report (console, file or `show`).
func Text(w io.Writer, r *Report, o TextOptions) {
	p := colors(o.Color)

	// Score
	bar := r.Score / 5
	sc := p.green
	switch {
	case r.Score < 60:
		sc = p.red
	case r.Score < 80:
		sc = p.yellow
	}
	fmt.Fprintf(w, "%s%s: %s%d/100 (%s)%s  %s%s%s%s\n", p.bold, i18n.T("score"), sc, r.Score, r.Grade, p.reset,
		sc, strings.Repeat("█", bar), p.dim+strings.Repeat("░", 20-bar), p.reset)
	if n := r.CapNote(); n != "" {
		fmt.Fprintf(w, "%s%s: %s%s\n", p.dim, i18n.T("ly_hcap"), n, p.reset)
	}
	s := r.Summary
	fmt.Fprintf(w, "%s%s %d%s  %s%s %d%s  %s%s %d%s  %s %d",
		p.green, i18n.T("PASS"), s.Pass, p.reset, p.red, i18n.T("FAIL"), s.Fail, p.reset,
		p.dim, i18n.T("SKIP"), s.Skip, p.reset, i18n.T("ERROR"), s.Error)
	if s.Fail > 0 {
		var parts []string
		for _, sev := range []string{"critical", "high", "medium", "low"} {
			if n := s.FailBySeverity[sev]; n > 0 {
				parts = append(parts, fmt.Sprintf("%s%s %d%s", p.sev(sev), i18n.T(sev), n, p.reset))
			}
		}
		fmt.Fprintf(w, "   │ %s", strings.Join(parts, "  "))
	}
	fmt.Fprintln(w)
	if o.Total > 0 && o.Total != len(r.Findings) {
		fmt.Fprintf(w, "%s%s%s\n", p.yellow, i18n.T("filtered", len(r.Findings), o.Total), p.reset)
	}

	// Attack paths
	section(w, p, i18n.T("attack_paths"))
	if len(r.AttackPaths) == 0 {
		fmt.Fprintf(w, "  %s%s%s\n", p.green, i18n.T("attack_none"), p.reset)
	}
	for _, f := range r.AttackPaths {
		fmt.Fprintf(w, "  %s %s%-8s%s %s  %s %s%s%s\n", sevLabel(p, f.Severity), p.bold, f.ID, p.reset, f.Title,
			tags(p, f.Offensive), p.dim, strings.Join(f.Offensive.Mitre, ","), p.reset)
		// Concrete chains found by probes (first few), then the generic note.
		for i, e := range f.Evidence {
			if i == 4 {
				fmt.Fprintf(w, "    %s⤷ … (+%d)%s\n", p.dim, len(f.Evidence)-4, p.reset)
				break
			}
			fmt.Fprintf(w, "    %s⤷%s %s\n", p.red, p.reset, e)
		}
		if n := f.Offensive.Note.String(); n != "" {
			fmt.Fprintf(w, "    %s↳ %s%s\n", p.dim, n, p.reset)
		}
	}

	// Findings
	section(w, p, i18n.T("findings"))
	var skipped []engine.Finding
	fails, passes := 0, 0
	for _, f := range r.Findings {
		switch f.Status {
		case engine.Skip:
			if o.Detail && o.Verbose {
				findingBlock(w, p, f, true)
			} else {
				skipped = append(skipped, f)
			}
			continue
		case engine.Pass:
			passes++
			if !o.Verbose {
				continue
			}
		default:
			fails++
		}
		findingBlock(w, p, f, o.Detail)
	}
	if fails == 0 {
		fmt.Fprintf(w, "  %s%s%s\n", p.green, i18n.T("no_fail"), p.reset)
	}
	if !o.Verbose && passes > 0 {
		fmt.Fprintf(w, "  %s%s%s\n", p.dim, i18n.T("passed_hidden", passes), p.reset)
	}

	// Compliance
	if len(r.Compliance) > 0 {
		section(w, p, i18n.T("compliance"))
		byFw := map[string][]ComplianceRow{}
		var fws []string
		for _, row := range r.Compliance {
			if _, ok := byFw[row.Framework]; !ok {
				fws = append(fws, row.Framework)
			}
			byFw[row.Framework] = append(byFw[row.Framework], row)
		}
		sort.Strings(fws)
		for _, fw := range fws {
			name := FrameworkNames[fw]
			if name == "" {
				name = fw
			}
			fmt.Fprintf(w, "  %s%s%s\n", p.bold, name, p.reset)
			for _, row := range byFw[fw] {
				fmt.Fprintf(w, "    %-12s %s%2d%s %s%s%s\n", row.Control, p.red, len(row.Failing), p.reset, p.dim, strings.Join(row.Failing, ", "), p.reset)
			}
		}
	}

	// Drift
	if r.Drift != nil {
		section(w, p, i18n.T("drift"))
		if len(r.Drift.NewFails) == 0 && len(r.Drift.Fixed) == 0 {
			fmt.Fprintf(w, "  %s\n", i18n.T("drift_none"))
		}
		if len(r.Drift.NewFails) > 0 {
			fmt.Fprintf(w, "  %s%s:%s %s\n", p.red, i18n.T("drift_new"), p.reset, strings.Join(r.Drift.NewFails, ", "))
		}
		if len(r.Drift.Fixed) > 0 {
			fmt.Fprintf(w, "  %s%s:%s %s\n", p.green, i18n.T("drift_fixed"), p.reset, strings.Join(r.Drift.Fixed, ", "))
		}
	}

	// Skipped (compact)
	if len(skipped) > 0 {
		section(w, p, fmt.Sprintf("%s (%d)", i18n.T("skipped"), len(skipped)))
		for _, f := range skipped {
			fmt.Fprintf(w, "  %s%-8s %s — %s%s\n", p.dim, f.ID, f.Title, f.Reason, p.reset)
		}
	}
	fmt.Fprintf(w, "\n%s%s%s\n", p.dim, i18n.T("duration", (time.Duration(r.DurationMS)*time.Millisecond).String()), p.reset)
}

// WriteText writes the full, detailed plain-text report to a file.
func WriteText(r *Report, path string) error {
	var b bytes.Buffer
	SavedHeader(&b, r, false)
	Text(&b, r, TextOptions{Verbose: true, Detail: true})
	return os.WriteFile(path, b.Bytes(), 0o600)
}

// Filter describes a subset of findings to display.
type Filter struct {
	IDs, Statuses, Categories map[string]bool
	MinRank                   int
}

func (f Filter) Empty() bool {
	return len(f.IDs) == 0 && len(f.Statuses) == 0 && len(f.Categories) == 0 && f.MinRank == 0
}

func (f Filter) match(x engine.Finding) bool {
	return (len(f.IDs) == 0 || f.IDs[strings.ToLower(x.ID)]) &&
		(len(f.Statuses) == 0 || f.Statuses[strings.ToLower(string(x.Status))]) &&
		(len(f.Categories) == 0 || f.Categories[strings.ToLower(x.Category)]) &&
		engine.SeverityRank[x.Severity] >= f.MinRank
}

// Filtered returns a shallow copy of r restricted to matching findings.
func (r *Report) Filtered(f Filter) *Report {
	if f.Empty() {
		return r
	}
	c := *r
	c.Findings, c.AttackPaths, c.Compliance = nil, nil, nil
	for _, x := range r.Findings {
		if f.match(x) {
			c.Findings = append(c.Findings, x)
		}
	}
	for _, x := range r.AttackPaths {
		if f.match(x) {
			c.AttackPaths = append(c.AttackPaths, x)
		}
	}
	return &c
}
