// AurorLinux — Linux & macOS security audit: hardening, attack paths, compliance.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"aurorlinux/checks"
	"aurorlinux/internal/engine"
	"aurorlinux/internal/facts"
	"aurorlinux/internal/graph"
	"aurorlinux/internal/i18n"
	"aurorlinux/internal/report"
)

const version = "1.3.0"

// author appears in the ASCII banner and the footer.
const author = "uandmeat6ix"

func main() {
	args := extractLang(os.Args[1:])
	if len(args) == 0 {
		args = []string{"audit"}
	}
	code := 0
	switch args[0] {
	case "audit":
		code = cmdAudit(args[1:])
	case "list":
		code = cmdList(args[1:])
	case "demo":
		code = cmdDemo(args[1:])
	case "show", "view", "ver":
		code = cmdShow(args[1:])
	case "version", "--version", "-V":
		fmt.Println("aurorlinux", version)
	case "help", "-h", "--help", "-help":
		fmt.Print(i18n.T("usage"))
	default:
		if strings.HasPrefix(args[0], "-") {
			code = cmdAudit(args)
		} else {
			fmt.Fprint(os.Stderr, i18n.T("usage"))
			code = 3
		}
	}
	os.Exit(code)
}

// extractLang enables Spanish with --esp (or AURORLINUX_LANG=es) and removes the flag.
func extractLang(in []string) []string {
	if strings.HasPrefix(strings.ToLower(os.Getenv("AURORLINUX_LANG")), "es") {
		i18n.Lang = "es"
	}
	var out []string
	for _, a := range in {
		switch a {
		case "--esp", "-esp", "--es":
			i18n.Lang = "es"
			continue
		}
		out = append(out, a)
	}
	return out
}

func loadChecks(extraDir string) ([]engine.Check, error) {
	cs, err := engine.LoadFS(checks.FS)
	if err != nil {
		return nil, err
	}
	if extraDir != "" {
		more, err := engine.LoadDir(extraDir)
		if err != nil {
			return nil, err
		}
		cs = engine.Merge(cs, more)
	}
	return cs, engine.Validate(cs)
}

func splitList(s string) map[string]bool {
	m := map[string]bool{}
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(strings.ToLower(x)); x != "" {
			m[x] = true
		}
	}
	return m
}

func isTTY() bool {
	fi, err := os.Stdout.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// defaultDir mirrors Lynis: /var/log when root, $HOME otherwise.
func defaultDir() string {
	if os.Geteuid() == 0 {
		return "/var/log"
	}
	if h, err := os.UserHomeDir(); err == nil {
		return h
	}
	return "."
}

func defaultJSON() string { return filepath.Join(defaultDir(), "aurorlinux-report.json") }

// openReport loads the last saved report for `show graph` / `show details`.
// Without root it falls back to the root report in /var/log, and explains
// (instead of a bare "not found") when that report needs sudo to be read.
func openReport(explicit string, cmd string) (*report.Report, bool) {
	cands := []string{defaultJSON()}
	if explicit != "" {
		cands = []string{explicit}
	} else if os.Geteuid() != 0 {
		cands = append(cands, "/var/log/aurorlinux-report.json")
	}
	for _, f := range cands {
		if _, err := os.Stat(f); err != nil {
			continue
		}
		r, err := report.ReadJSON(f)
		if err == nil {
			if r.Lang == "es" {
				i18n.Lang = "es"
			}
			return r, true
		}
		if errors.Is(err, os.ErrPermission) {
			fmt.Fprintln(os.Stderr, i18n.T("ly_report_root", f, cmd))
		} else {
			fmt.Fprintln(os.Stderr, "aurorlinux:", i18n.T("err_report", f, err))
		}
		return nil, false
	}
	fmt.Fprintln(os.Stderr, i18n.T("ly_no_report", cands[0]))
	return nil, false
}

func firewallActive(fs []engine.Finding) bool {
	for _, f := range fs {
		if (f.ID == "FW-001" || f.ID == "MAC-004") && f.Status == engine.Pass {
			return true
		}
	}
	return false
}

func cmdAudit(args []string) int {
	// Lynis syntax: aurorlinux audit system [options]
	if len(args) > 0 && args[0] == "system" {
		args = args[1:]
	}
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	txtOut := fs.String("report", "", "")
	detail := fs.Bool("d", false, "")
	modern := fs.Bool("modern", false, "")
	ignoreWhen := fs.Bool("ignore-when", false, "")
	quickLong := fs.Bool("quick", false, "") // no visual pacing (fast run)
	quickShort := fs.Bool("Q", false, "")
	wait := fs.Bool("wait", false, "")
	quietLong := fs.Bool("quiet", false, "")
	noColors := fs.Bool("no-colors", false, "")
	cron := fs.Bool("cronjob", false, "")
	pentest := fs.Bool("pentest", false, "")
	warnOnly := fs.Bool("warnings-only", false, "")
	logFlag := fs.String("logfile", "", "")
	datFlag := fs.String("report-file", "", "")
	noLog := fs.Bool("no-log", false, "")
	tests := fs.String("tests", "", "")
	verboseLong := fs.Bool("verbose", false, "")
	delayMS := fs.Int("delay", -1, "") // ms between streamed lines; default 180 on a terminal
	jsonOut := fs.String("json", "", "")
	htmlOut := fs.String("html", "", "")
	fixOut := fs.String("fix-script", "", "")
	aiOut := fs.String("ai", "", "")
	anon := fs.Bool("anon", false, "")
	baseline := fs.String("baseline", "", "")
	checksDir := fs.String("checks", "", "")
	category := fs.String("category", "", "")
	only := fs.String("only", "", "")
	minSev := fs.String("min-severity", "", "")
	workers := fs.Int("workers", runtime.NumCPU()*2, "")
	noColor := fs.Bool("no-color", false, "")
	quiet := fs.Bool("q", false, "")
	verbose := fs.Bool("v", false, "")
	fs.Usage = func() { fmt.Fprint(os.Stderr, i18n.T("usage")) }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 3
	}

	*quiet = *quiet || *quietLong
	*noColor = *noColor || *noColors || *cron
	*verbose = *verbose || *verboseLong
	if *tests != "" {
		*only = strings.Join(strings.Fields(strings.ReplaceAll(*tests, ",", " ")), ",")
	}
	if *pentest && *category == "" { // linPEAS-like focus: points of interest for escalation
		*category = "privesc,credentials,privileges,accounts"
	}

	all, err := loadChecks(*checksDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "aurorlinux:", err)
		return 3
	}

	cats, ids := splitList(*category), splitList(*only)
	minRank := 0
	if *minSev != "" {
		r, ok := engine.SeverityRank[strings.ToLower(*minSev)]
		if !ok {
			fmt.Fprintln(os.Stderr, "aurorlinux: invalid -min-severity", *minSev)
			return 3
		}
		minRank = r
	}
	var sel []engine.Check
	for _, c := range all {
		if !c.Applies(runtime.GOOS) ||
			(len(cats) > 0 && !cats[strings.ToLower(c.Category)]) ||
			(len(ids) > 0 && !ids[strings.ToLower(c.ID)]) ||
			engine.SeverityRank[c.Severity] < minRank {
			continue
		}
		sel = append(sel, c)
	}
	if len(sel) == 0 {
		fmt.Fprintln(os.Stderr, i18n.T("no_checks"))
		return 3
	}
	// Execute in display order (section by section) so streamed lines flow in order.
	sort.SliceStable(sel, func(i, j int) bool {
		return report.SectionRank(sel[i].Category) < report.SectionRank(sel[j].Category)
	})

	console := !*quiet && *jsonOut != "-"
	color := console && !*noColor && os.Getenv("NO_COLOR") == "" && isTTY()
	lynis := console && !*modern && !*detail
	delay := time.Duration(*delayMS) * time.Millisecond
	if *delayMS < 0 { // default: Lynis-like pace, only on an interactive terminal
		delay = 0
		if lynis && isTTY() && !*cron && !*quickLong && !*quickShort {
			delay = 180 * time.Millisecond
		}
	}

	// Lynis-style files: log + key=value report data, plus the JSON used by `show`.
	dir := defaultDir()
	logPath := filepath.Join(dir, "aurorlinux.log")
	if *logFlag != "" {
		logPath = *logFlag
	}
	if *noLog {
		logPath = ""
	}
	datPath := filepath.Join(dir, "aurorlinux-report.dat")
	if *datFlag != "" {
		datPath = *datFlag
	}
	jsonPath := filepath.Join(filepath.Dir(datPath), "aurorlinux-report.json")

	lo := report.LynisOptions{Color: color, Cron: *cron, WarningsOnly: *warnOnly, Wait: *wait && isTTY(),
		Verbose: *verbose, LogFile: logPath, DatFile: datPath, JSONFile: jsonPath, Pentest: *pentest, Delay: delay, Author: author}

	st := facts.NewStore()
	host := report.CollectHost(st)
	switch {
	case lynis:
		if !*warnOnly {
			lo.Banner(os.Stdout, version, host)
		}
		lo.Init(os.Stdout, version, host, len(all), len(sel))
	case console:
		report.Header(os.Stdout, version, host, len(sel), *workers, color)
	}

	start := time.Now()
	runner := engine.Start(sel, st, engine.Options{Workers: *workers, IgnoreWhen: *ignoreWhen})
	if lynis { // print each test line as soon as its result is ready, in order
		cats := make([]string, len(sel))
		for i, c := range sel {
			cats[i] = c.Category
		}
		lo.Stream(os.Stdout, cats, runner.Get)
	}
	findings := runner.Wait()
	elapsed := time.Since(start) - time.Duration(len(sel))*delay
	ordered := append([]engine.Finding(nil), findings...) // execution order, before Build sorts
	r := report.Build(version, host, start, elapsed, findings)
	// Attack graph: chain the edges emitted by probes into shortest paths to root.
	srcToCheck := map[string]string{}
	for _, c := range all {
		srcToCheck[c.Source.Type+":"+c.Source.Key] = c.ID
	}
	r.SetGraph(graph.Build(st.Edges(), st.Principals(), srcToCheck, facts.GroupsOf))
	r.Components = report.Components{Firewall: firewallActive(findings),
		Intrusion: st.IntrusionSoftware(), Malware: st.MalwareScanner()}
	groups := report.GroupSections(ordered)

	if lynis {
		lo.Graph(os.Stdout, r.Graph)
	}
	if *baseline != "" {
		if err := r.ApplyBaseline(*baseline); err != nil {
			fmt.Fprintln(os.Stderr, "aurorlinux:", i18n.T("err_baseline", err))
		}
	}

	// Write the Lynis-style files first so the summary can point to them.
	if logPath != "" {
		if err := report.WriteLog(r, logPath, groups); err != nil {
			fmt.Fprintln(os.Stderr, "aurorlinux:", err)
			lo.LogFile = ""
		}
	}
	if err := report.WriteDat(r, datPath, groups); err != nil {
		fmt.Fprintln(os.Stderr, "aurorlinux:", err)
		lo.DatFile = ""
	}
	if err := report.WriteJSON(r, jsonPath); err != nil {
		fmt.Fprintln(os.Stderr, "aurorlinux:", err)
		lo.JSONFile = ""
	}

	switch {
	case lynis: // sections were already streamed above
		lo.Results(os.Stdout, r)
	case console:
		report.Text(os.Stdout, r, report.TextOptions{Color: color, Verbose: *verbose, Detail: *detail})
		report.GraphText(os.Stdout, r.Graph, color)
	}

	info := os.Stdout
	if !console {
		info = os.Stderr
	}
	if *jsonOut != "" {
		if err := report.WriteJSON(r, *jsonOut); err != nil {
			fmt.Fprintln(os.Stderr, "aurorlinux:", err)
			return 3
		}
		if *jsonOut != "-" && !*quiet {
			fmt.Fprintln(info, i18n.T("written", *jsonOut))
			esp := ""
			if i18n.Lang == "es" {
				esp = " --esp"
			}
			fmt.Fprintln(info, i18n.T("view_hint", *jsonOut, esp))
		}
	}
	if *txtOut != "" {
		if err := report.WriteText(r, *txtOut); err != nil {
			fmt.Fprintln(os.Stderr, "aurorlinux:", err)
			return 3
		}
		if !*quiet {
			fmt.Fprintln(info, i18n.T("written", *txtOut))
		}
	}
	if *htmlOut != "" {
		if err := report.WriteHTML(r, *htmlOut); err != nil {
			fmt.Fprintln(os.Stderr, "aurorlinux:", err)
			return 3
		}
		if !*quiet {
			fmt.Fprintln(info, i18n.T("written", *htmlOut))
		}
	}
	if *fixOut != "" {
		if _, err := report.WriteFixScript(r, *fixOut); err != nil {
			fmt.Fprintln(os.Stderr, "aurorlinux:", err)
			return 3
		}
		if !*quiet {
			fmt.Fprintln(info, i18n.T("fix_written", *fixOut))
		}
	}

	if *aiOut != "" {
		if err := writeAI(r, *aiOut, *anon); err != nil {
			fmt.Fprintln(os.Stderr, "aurorlinux:", err)
			return 3
		}
		if !*quiet && *aiOut != "-" {
			fmt.Fprintln(info, i18n.T("ai_written", *aiOut))
		}
	}

	switch {
	case r.Summary.FailBySeverity["critical"]+r.Summary.FailBySeverity["high"] > 0:
		return 2
	case r.Summary.Fail > 0:
		return 1
	}
	return 0
}

// cmdShow re-renders a saved JSON report in the terminal: detailed view,
// filters, and a pager when interactive. Built for servers without a browser.
func cmdShow(args []string) int {
	// Lynis-style subcommands: show details TEST-ID | show version | show tests
	if len(args) > 0 {
		switch args[0] {
		case "version":
			fmt.Println(version)
			return 0
		case "tests":
			return cmdList(args[1:])
		case "ai":
			return cmdShowAI(args[1:])
		case "graph":
			file := ""
			if len(args) > 1 && strings.HasSuffix(args[1], ".json") {
				file = args[1]
			}
			r, ok := openReport(file, "graph")
			if !ok {
				return 3
			}
			report.GraphText(os.Stdout, r.Graph, isTTY() && os.Getenv("NO_COLOR") == "")
			return 0
		case "details":
			if len(args) < 2 {
				fmt.Fprint(os.Stderr, i18n.T("usage"))
				return 3
			}
			file := ""
			for i := 2; i+1 < len(args); i++ {
				if strings.TrimLeft(args[i], "-") == "report-file" {
					file = filepath.Join(filepath.Dir(args[i+1]), "aurorlinux-report.json")
				}
			}
			r, ok := openReport(file, "details "+args[1])
			if !ok {
				return 3
			}
			view := r.Filtered(report.Filter{IDs: splitList(args[1])})
			if len(view.Findings) == 0 {
				fmt.Fprintln(os.Stderr, i18n.T("ly_no_test", args[1], file))
				return 3
			}
			report.Text(os.Stdout, view, report.TextOptions{Color: isTTY() && os.Getenv("NO_COLOR") == "",
				Detail: true, Verbose: true, Total: len(r.Findings)})
			return 0
		}
	}
	// Allow the file before or after the flags: show base.json -id SSH-001
	var file string
	var rest []string
	for _, a := range args {
		if file == "" && !strings.HasPrefix(a, "-") && (len(rest) == 0 || !needsValue(rest[len(rest)-1])) {
			file = a
			continue
		}
		rest = append(rest, a)
	}
	fs := flag.NewFlagSet("show", flag.ContinueOnError)
	ids := fs.String("id", "", "")
	status := fs.String("status", "", "")
	category := fs.String("category", "", "")
	minSev := fs.String("min-severity", "", "")
	verbose := fs.Bool("v", false, "")
	noPager := fs.Bool("no-pager", false, "")
	noColor := fs.Bool("no-color", false, "")
	fs.Usage = func() { fmt.Fprint(os.Stderr, i18n.T("usage")) }
	if err := fs.Parse(rest); err != nil {
		return 3
	}
	if file == "" && fs.NArg() > 0 {
		file = fs.Arg(0)
	}
	if file == "" {
		fmt.Fprint(os.Stderr, i18n.T("usage"))
		return 3
	}
	r, err := report.ReadJSON(file)
	if err != nil {
		fmt.Fprintln(os.Stderr, "aurorlinux:", i18n.T("err_report", file, err))
		return 3
	}
	// Findings text is stored already localized: match the UI language to it.
	if r.Lang == "es" {
		i18n.Lang = "es"
	}
	f := report.Filter{IDs: splitList(*ids), Statuses: splitList(*status), Categories: splitList(*category)}
	if *minSev != "" {
		f.MinRank = engine.SeverityRank[strings.ToLower(*minSev)]
	}
	view := r.Filtered(f)

	tty := isTTY()
	color := tty && !*noColor && os.Getenv("NO_COLOR") == ""
	var buf strings.Builder
	report.SavedHeader(&buf, r, color)
	// Filtering by ID implies the user wants to see those checks whatever their status.
	report.Text(&buf, view, report.TextOptions{
		Color: color, Detail: true, Verbose: *verbose || len(f.IDs) > 0 || len(f.Statuses) > 0,
		Total: len(r.Findings),
	})
	if tty && !*noPager {
		if err := page(buf.String()); err == nil {
			return 0
		}
	}
	fmt.Print(buf.String())
	return 0
}

func needsValue(flagName string) bool {
	switch strings.TrimLeft(flagName, "-") {
	case "id", "status", "category", "min-severity":
		return true
	}
	return false
}

// page sends text through $PAGER (default: less -RFX, which exits if it fits on one screen).
func page(text string) error {
	pager := os.Getenv("PAGER")
	var cmd *exec.Cmd
	switch {
	case pager != "":
		cmd = exec.Command("sh", "-c", pager)
	default:
		if _, err := exec.LookPath("less"); err != nil {
			return err
		}
		cmd = exec.Command("less", "-RFX")
	}
	cmd.Stdin = strings.NewReader(text)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}

func cmdList(args []string) int {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	showAll := fs.Bool("all", false, "")
	checksDir := fs.String("checks", "", "")
	if err := fs.Parse(args); err != nil {
		return 3
	}
	all, err := loadChecks(*checksDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "aurorlinux:", err)
		return 3
	}
	n := 0
	for _, c := range all {
		if c.Applies(runtime.GOOS) {
			n++
		}
	}
	fmt.Println(i18n.T("loaded", len(all), n, runtime.GOOS))
	fmt.Println(i18n.T("list_hdr"))
	for _, c := range all {
		if !*showAll && !c.Applies(runtime.GOOS) {
			continue
		}
		var tags []string
		if c.Offensive.Privesc {
			tags = append(tags, i18n.T("privesc"))
		}
		if c.Offensive.Lateral {
			tags = append(tags, i18n.T("lateral"))
		}
		if c.Offensive.Persistence {
			tags = append(tags, i18n.T("persistence"))
		}
		t := ""
		if len(tags) > 0 {
			t = " [" + strings.Join(tags, ",") + "]"
		}
		fmt.Printf("%-11s %-9s %-11s %-14s %s%s\n", c.ID, c.Severity, c.Category, strings.Join(c.Platforms, ","), c.Title.String(), t)
	}
	return 0
}

// cmdShowAI writes the AI remediation prompt from the last saved report:
// aurorlinux show ai [REPORT.json] [-o FILE] [-anon]
func cmdShowAI(args []string) int {
	var file string
	var rest []string
	for _, a := range args {
		if file == "" && strings.HasSuffix(a, ".json") && !strings.HasPrefix(a, "-") {
			file = a
			continue
		}
		rest = append(rest, a)
	}
	fs := flag.NewFlagSet("show ai", flag.ContinueOnError)
	out := fs.String("o", "aurorlinux-ai.md", "")
	anon := fs.Bool("anon", false, "")
	fs.Usage = func() { fmt.Fprint(os.Stderr, i18n.T("usage")) }
	if err := fs.Parse(rest); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 3
	}
	r, ok := openReport(file, "ai")
	if !ok {
		return 3
	}
	if err := writeAI(r, *out, *anon); err != nil {
		fmt.Fprintln(os.Stderr, "aurorlinux:", err)
		return 3
	}
	if *out != "-" {
		fmt.Fprintln(os.Stderr, i18n.T("ai_written", *out))
	}
	return 0
}

// writeAI writes the AI prompt and, when run through sudo, hands the file to
// the invoking user so it can be opened and uploaded without root.
func writeAI(r *report.Report, path string, anon bool) error {
	if err := report.WriteAIFile(r, path, report.AIOptions{Anonymize: anon}); err != nil {
		return err
	}
	if path != "-" && os.Geteuid() == 0 {
		var uid, gid int
		if _, err := fmt.Sscan(os.Getenv("SUDO_UID"), &uid); err == nil && uid > 0 {
			if _, err := fmt.Sscan(os.Getenv("SUDO_GID"), &gid); err != nil {
				gid = -1
			}
			_ = os.Chown(path, uid, gid)
		}
	}
	return nil
}
