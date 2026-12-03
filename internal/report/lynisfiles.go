package report

import (
	"fmt"
	"os"
	"strings"
	"time"

	"aurorlinux/internal/engine"
)

// Components mirrors Lynis' "Software components" block.
type Components struct {
	Firewall  bool `json:"firewall"`
	Intrusion bool `json:"intrusion_software"`
	Malware   bool `json:"malware_scanner"`
}

func clean(s string) string {
	return strings.NewReplacer("|", "/", "\n", " ", "\r", " ").Replace(s)
}

// WriteDat writes a Lynis-style report data file (key=value, [] for repeated keys).
func WriteDat(r *Report, path string, groups []SectionGroup) error {
	var b strings.Builder
	kv := func(k, v string) { fmt.Fprintf(&b, "%s=%s\n", k, clean(v)) }
	b.WriteString("# AurorLinux Report\n")
	kv("report_version_major", "1")
	kv("report_version_minor", "0")
	kv("report_datetime_start", r.Started.Format("2006-01-02 15:04:05"))
	kv("auditor", "[Not Specified]")
	kv("aurorlinux_version", r.Version)
	kv("os", r.Host.Platform)
	kv("os_fullname", r.Host.OS)
	kv("os_kernel_version", r.Host.Kernel)
	kv("hostname", r.Host.Hostname)
	kv("architecture", r.Host.Arch)
	container := "0"
	if r.Host.Container != "" {
		container = "1"
	}
	kv("container", container)
	kv("container_type", r.Host.Container)
	lens := "root"
	if !r.Host.IsRoot {
		lens = "user:" + r.Host.User
	}
	kv("lens", lens)
	var executed, skipped []string
	for _, g := range groups {
		for _, f := range g.Findings {
			if f.Status == engine.Skip {
				skipped = append(skipped, f.ID)
			} else {
				executed = append(executed, f.ID)
			}
		}
	}
	kv("tests_executed", strings.Join(executed, "|")+"|")
	kv("tests_skipped", strings.Join(skipped, "|")+"|")
	warnings, suggestions := r.Split()
	line := func(key string, f engine.Finding) {
		fmt.Fprintf(&b, "%s[]=%s|%s|%s|%s|\n", key, f.ID, clean(f.Title), clean(strings.Join(f.Evidence, "; ")), clean(f.Remediation))
	}
	for _, f := range warnings {
		line("warning", f)
	}
	for _, f := range suggestions {
		line("suggestion", f)
	}
	for _, f := range r.AttackPaths {
		for _, e := range f.Evidence {
			fmt.Fprintf(&b, "attack_path[]=%s|%s|\n", f.ID, clean(e))
		}
	}
	for _, gp := range r.Graph {
		var hops []string
		for _, h := range gp.Hops {
			if !h.Membership {
				hops = append(hops, clean(h.Via))
			}
		}
		poss := "0"
		if gp.Possible {
			poss = "1"
		}
		fmt.Fprintf(&b, "attack_graph[]=%s|%s|%d|%s|%s|%s|\n", strings.Join(gp.Starts, ","), gp.Target, gp.Steps(), poss,
			strings.Join(gp.Checks(), ">"), strings.Join(hops, " > "))
	}
	for _, c := range r.Compliance {
		fmt.Fprintf(&b, "compliance_fail[]=%s|%s|%s|\n", c.Framework, c.Control, strings.Join(c.Failing, ","))
	}
	b01 := func(v bool) string {
		if v {
			return "1"
		}
		return "0"
	}
	kv("firewall_active", b01(r.Components.Firewall))
	kv("intrusion_software", b01(r.Components.Intrusion))
	kv("malware_scanner_installed", b01(r.Components.Malware))
	kv("hardening_index", fmt.Sprint(r.Score))
	kv("tests_performed", fmt.Sprint(r.Summary.Pass+r.Summary.Fail+r.Summary.Error))
	kv("report_datetime_end", r.Started.Add(time.Duration(r.DurationMS)*time.Millisecond).Format("2006-01-02 15:04:05"))
	kv("finish", "true")
	return os.WriteFile(path, []byte(b.String()), 0o600)
}

// WriteLog writes a Lynis-style debug log ("YYYY-MM-DD HH:MM:SS text").
func WriteLog(r *Report, path string, groups []SectionGroup) error {
	var b strings.Builder
	ts := r.Started
	log := func(format string, a ...any) {
		fmt.Fprintf(&b, "%s %s\n", ts.Format("2006-01-02 15:04:05"), fmt.Sprintf(format, a...))
	}
	brk := func() { log("====") }
	log("Starting AurorLinux %s with PID %d", r.Version, os.Getpid())
	log("Hostname: %s", r.Host.Hostname)
	log("Operating system: %s (%s/%s), kernel %s", r.Host.OS, r.Host.Platform, r.Host.Arch, r.Host.Kernel)
	log("Lens: %s", r.Host.Lens())
	if r.Host.Container != "" {
		log("Container: %s", r.Host.Container)
	}
	for _, g := range groups {
		brk()
		log("Action: Performing tests from category: %s", g.Name)
		for _, f := range g.Findings {
			brk()
			log("Performing test ID %s (%s)", f.ID, checkText(f))
			log("Result: %s (severity %s)", f.Status, f.Severity)
			if f.Reason != "" {
				log("Result: %s", f.Reason)
			}
			for _, e := range f.Evidence {
				log("Result: found %s", e)
			}
			switch {
			case f.Status != engine.Fail:
			case engine.SeverityRank[f.Severity] >= engine.SeverityRank["high"]:
				log("Warning: %s [test:%s] [details:%s] [solution:%s]", f.Title, f.ID, clean(strings.Join(f.Evidence, "; ")), clean(f.Remediation))
			default:
				log("Suggestion: %s [test:%s] [details:%s] [solution:%s]", f.Title, f.ID, clean(strings.Join(f.Evidence, "; ")), clean(f.Remediation))
			}
		}
	}
	brk()
	log("Action: Building attack graph")
	for _, gp := range r.Graph {
		log("Attack path: %s => %s (%d steps, possible=%v) [%s]", strings.Join(gp.Starts, ","), gp.Target, gp.Steps(), gp.Possible, strings.Join(gp.Checks(), " > "))
		for _, h := range gp.Hops {
			log("  hop: %s -> %s via %s", h.From, h.To, h.Via)
		}
	}
	brk()
	log("Hardening index : %d", r.Score)
	log("Tests performed : %d", r.Summary.Pass+r.Summary.Fail+r.Summary.Error)
	log("Tests skipped   : %d", r.Summary.Skip)
	log("Attack paths    : %d", len(r.AttackPaths))
	log("AurorLinux %s", r.Version)
	log("Program ended successfully")
	brk()
	return os.WriteFile(path, []byte(b.String()), 0o600)
}
