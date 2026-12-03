package main

import (
	"flag"
	"fmt"
	"os"
	"sort"
	"time"

	"aurorlinux/internal/engine"
	"aurorlinux/internal/facts"
	"aurorlinux/internal/graph"
	"aurorlinux/internal/i18n"
	"aurorlinux/internal/report"
)

// cmdDemo renders a full audit of a FICTITIOUS Ubuntu server ("web01") with
// sample results, using the real catalog and renderer. It audits nothing; it
// exists for documentation, screenshots and the README GIF without exposing
// data from the machine it runs on.
func cmdDemo(args []string) int {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	delayMS := fs.Int("delay", -1, "")
	quick := fs.Bool("Q", false, "")
	noColors := fs.Bool("no-colors", false, "")
	forceColor := fs.Bool("color", false, "") // force ANSI colors (e.g. to capture the README GIF)
	if err := fs.Parse(args); err != nil {
		return 3
	}
	all, err := loadChecks("")
	if err != nil {
		fmt.Fprintln(os.Stderr, "aurorlinux:", err)
		return 3
	}
	var sel []engine.Check
	for _, c := range all {
		if c.Applies("linux") {
			sel = append(sel, c)
		}
	}
	sort.SliceStable(sel, func(i, j int) bool {
		return report.SectionRank(sel[i].Category) < report.SectionRank(sel[j].Category)
	})

	t := i18n.T
	type fix struct {
		st engine.Status
		ev []string
	}
	fixture := map[string]fix{
		"SSH-001":     {engine.Fail, []string{"yes"}},
		"SSH-002":     {engine.Fail, []string{"yes"}},
		"SSH-004":     {engine.Fail, []string{"6"}},
		"SSH-006":     {engine.Fail, []string{"yes"}},
		"KRN-004":     {engine.Fail, []string{"0"}},
		"KRN-006":     {engine.Fail, []string{"0"}},
		"KRN-009":     {engine.Fail, []string{"1"}},
		"FS-006":      {engine.Fail, []string{"rw,nosuid,nodev,relatime"}},
		"LOG-001":     {engine.Fail, []string{"inactive"}},
		"FW-001":      {engine.Fail, []string{"inactive"}},
		"PE-SUDO-001": {engine.Fail, []string{"deploy → (root) NOPASSWD: /usr/bin/vim /etc/nginx/nginx.conf ⇒ " + t("sv_gtfo", "vim")}},
		"PE-CRON-001": {engine.Fail, []string{t("cr_job", "/etc/cron.d/backup", "root", t("ev_writable", "/opt/backup/backup.sh", t("ev_user", "ci")))}},
		"PE-GRP-001":  {engine.Fail, []string{t("gr_member", "bob, alice", "docker", t("gh_docker"))}},
		"PE-CRED-002": {engine.Fail, []string{"/var/www/html/.env:4 — password/secret [" + t("redacted", 18) + "]"}},
		"PE-CTR-001":  {engine.Skip, nil},
	}
	findings := make([]engine.Finding, len(sel))
	for i, c := range sel {
		f := engine.NewFinding(c)
		f.Status = engine.Pass
		if x, ok := fixture[c.ID]; ok {
			f.Status, f.Evidence = x.st, x.ev
			if x.st == engine.Skip {
				f.Reason = t("not_container")
			}
		}
		findings[i] = f
	}

	host := report.Host{Hostname: "web01", OS: "Ubuntu 22.04.4 LTS", Platform: "linux", Arch: "amd64",
		Kernel: "5.15.0-105-generic", IsRoot: true, User: "root", UID: 0}
	color := *forceColor || (!*noColors && os.Getenv("NO_COLOR") == "" && isTTY())
	delay := time.Duration(*delayMS) * time.Millisecond
	if *delayMS < 0 {
		delay = 0
		if isTTY() && !*quick {
			delay = 180 * time.Millisecond
		}
	}
	lo := report.LynisOptions{Color: color, Delay: delay, Author: author, LogFile: "/var/log/aurorlinux.log",
		DatFile: "/var/log/aurorlinux-report.dat", JSONFile: "/var/log/aurorlinux-report.json"}

	lo.Banner(os.Stdout, version, host)
	fmt.Printf("\n  %s\n", t("demo_notice"))
	lo.Init(os.Stdout, version, host, len(all), len(sel))
	cats := make([]string, len(sel))
	for i, c := range sel {
		cats[i] = c.Category
	}
	lo.Stream(os.Stdout, cats, func(i int) engine.Finding { return findings[i] })

	edges := []facts.Edge{
		{From: "user:deploy", To: facts.NodeRoot, Via: t("ge_sudo", "/usr/bin/vim /etc/nginx/nginx.conf"), Source: "probe:sudo_vectors"},
		{From: "user:ci", To: facts.NodeRoot, Via: t("ge_cron", "/opt/backup/backup.sh", "root"), Source: "probe:cron"},
		{From: "group:docker", To: facts.NodeRoot, Via: t("gh_docker"), Source: "probe:groups"},
		{From: "user:www-data", To: "user:bob", Via: t("ge_secret", "bob"), Evidence: "/var/www/html/.env:4", Source: "probe:cred_files", Possible: true},
	}
	principals := []facts.Principal{{Name: "www-data", UID: 33}, {Name: "deploy", UID: 1001}, {Name: "ci", UID: 1002},
		{Name: "bob", UID: 1003, Groups: []string{"docker"}}, {Name: "alice", UID: 1004, Groups: []string{"docker"}}}
	srcToCheck := map[string]string{}
	for _, c := range all {
		srcToCheck[c.Source.Type+":"+c.Source.Key] = c.ID
	}
	r := report.Build(version, host, time.Now(), 2300*time.Millisecond, append([]engine.Finding(nil), findings...))
	r.Components = report.Components{Firewall: false, Intrusion: true, Malware: false}
	r.SetGraph(graph.Build(edges, principals, srcToCheck, nil))
	lo.Graph(os.Stdout, r.Graph)
	lo.Results(os.Stdout, r)
	return 0
}
