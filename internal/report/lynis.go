package report

// Lynis-style console presentation, replicated from CISOfy Lynis 3.1.x
// (include/functions Display/InsertSection, include/report):
//
//   [ AurorLinux x.y.z ]  + 80 '#' banner
//   [+] Section           + 36 '-' underline (yellow)
//     - test text ......................................... [ OK ]
//   "[ RESULT ]" opens at column 62 (text + padding = 61 chars, then " [")
//   -[ AurorLinux x.y.z Results ]-  Warnings (!) / Suggestions (*)
//   Follow-up, security scan details, hardening index bar of 20 '#', files.

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"aurorlinux/internal/engine"
	"aurorlinux/internal/i18n"
)

const (
	lynisCol    = 61
	sectionRule = "------------------------------------"                                             // 36
	resultsRule = "----------------------------"                                                     // 28
	hashLine    = "################################################################################" // 80
	eqLine      = "================================================================================" // 80
	RepoURL     = "https://github.com/uandmeat6ix/aurorlinux"
)

// LynisOptions controls the Lynis-style console.
type LynisOptions struct {
	Color        bool
	Cron         bool // --cronjob: no colors, no alignment
	WarningsOnly bool // --warnings-only
	Wait         bool // --wait: pause between sections
	Verbose      bool // show skip reasons
	LogFile      string
	DatFile      string
	JSONFile     string
	Pentest      bool
	Delay        time.Duration // visual pause between streamed lines (TTY only)
	Author       string
}

// Lynis colors (include/consts): GREEN 1;32 RED 1;31 YELLOW 1;33 WHITE 1;37 CYAN 0;36 MAGENTA 1;35.
type lpal struct{ reset, green, red, yellow, white, cyan, magenta, gray, bgWarn string }

func lynisColors(o LynisOptions) lpal {
	if !o.Color || o.Cron {
		return lpal{}
	}
	return lpal{"\033[0m", "\033[1;32m", "\033[1;31m", "\033[1;33m", "\033[1;37m", "\033[0;36m", "\033[1;35m", "\033[0;37m", "\033[30;43m"}
}

// Display mirrors Lynis' Display(): indent + text, padded so "[" lands on column 62.
func (o LynisOptions) Display(w io.Writer, indent int, text, result, color string) {
	p := lynisColors(o)
	if o.WarningsOnly && result != i18n.T("st_warning") {
		return
	}
	if o.Cron {
		if result != "" {
			fmt.Fprintf(w, "%s [ %s ]\n", text, result)
		} else {
			fmt.Fprintln(w, text)
		}
		return
	}
	s := strings.Repeat(" ", indent) + text
	if result == "" {
		fmt.Fprintln(w, s)
		return
	}
	pad := lynisCol - utf8.RuneCountInString(s)
	if pad < 0 {
		pad = 0
	}
	fmt.Fprintf(w, "%s%s [ %s%s%s ]\n", s, strings.Repeat(" ", pad), color, result, p.reset)
}

// Section mirrors InsertSection: blank line, "[+] Name" (yellow), 36 dashes.
func (o LynisOptions) Section(w io.Writer, name string, plugin bool) {
	if o.WarningsOnly {
		return
	}
	p := lynisColors(o)
	c := p.yellow
	if plugin {
		c = p.magenta
	}
	fmt.Fprintf(w, "\n[+] %s%s%s\n%s\n", c, name, p.reset, sectionRule)
	o.tick(3) // a visible beat between sections, as when Lynis loads a test category
}

// auroraRows colors the ASCII art like an aurora: green → cyan → blue → magenta.
var auroraRows = []string{"\033[1;32m", "\033[1;36m", "\033[0;36m", "\033[1;34m", "\033[1;35m"}

// tick paces the output (Lynis prints tests as they run, never all at once).
func (o LynisOptions) tick(mult float64) {
	if o.Delay > 0 {
		time.Sleep(time.Duration(float64(o.Delay) * mult))
	}
}

// Banner prints the ASCII-art header (name, version, author) and the
// Lynis-style "[ name version ]" + '#' block.
func (o LynisOptions) Banner(w io.Writer, version string, h Host) {
	p := lynisColors(o)
	fmt.Fprintln(w)
	for i, row := range ASCIIArt("AurorLinux") {
		c := ""
		if p.reset != "" {
			c = auroraRows[i%len(auroraRows)]
		}
		fmt.Fprintf(w, "  %s%s%s\n", c, row, p.reset)
		o.tick(0.5)
	}
	author := o.Author
	if author == "" {
		author = "-"
	}
	fmt.Fprintf(w, "\n  %s[ AurorLinux %s ]%s  ·  %s %s%s%s\n\n%s\n", p.white, version, p.reset,
		i18n.T("ly_author"), p.cyan, author, p.reset, hashLine)
	o.tick(1)
	fmt.Fprintf(w, "  %s\n  %s\n  %s\n\n  %s\n  %s\n%s\n", i18n.T("ly_b1"), i18n.T("ly_b2"), i18n.T("ly_b3"),
		RepoURL, i18n.T("ly_b4"), hashLine)
	if !h.IsRoot {
		fmt.Fprintf(w, "\n%s\n  %sNON-PRIVILEGED SCAN MODE%s\n\n  %s\n  %s\n%s\n", hashLine, p.yellow, p.reset,
			i18n.T("ly_np1", h.User), i18n.T("ly_np2"), hashLine)
		o.tick(4) // Lynis sleeps a few seconds on its non-privileged notice
	}
}

// Init prints the "Initializing program" phase and the program details block.
func (o LynisOptions) Init(w io.Writer, version string, h Host, loaded, applicable int) {
	p := lynisColors(o)
	o.Section(w, i18n.T("ly_init"), false)
	o.Display(w, 2, "- "+i18n.T("ly_detect_os"), i18n.T("st_done"), p.green)
	o.tick(2)
	o.Display(w, 2, "- "+i18n.T("ly_load_checks", loaded), i18n.T("st_done"), p.green)
	o.tick(2)
	if o.WarningsOnly {
		return
	}
	rows := [][2]string{
		{i18n.T("ly_pv"), version},
		{i18n.T("ly_os"), fmt.Sprintf("%s (%s/%s)", h.OS, h.Platform, h.Arch)},
		{i18n.T("ly_kernel"), h.Kernel},
		{i18n.T("ly_host"), h.Hostname},
		{i18n.T("ly_lens"), h.Lens()},
	}
	if h.Container != "" {
		rows = append(rows, [2]string{i18n.T("ly_container"), h.Container})
	}
	rows = append(rows,
		[2]string{i18n.T("ly_tests"), fmt.Sprint(applicable)},
		[2]string{i18n.T("ly_log"), orDash(o.LogFile)},
		[2]string{i18n.T("ly_report"), orDash(o.DatFile)})
	fmt.Fprintf(w, "\n  ---------------------------------------------------\n")
	for _, r := range rows {
		o.tick(0.3)
		fmt.Fprintf(w, "  %s %s\n", padR(r[0]+":", 26), r[1])
	}
	fmt.Fprintf(w, "  ---------------------------------------------------\n")
}

// padR pads by rune count (fmt's %-*s counts bytes, which breaks with "í", "ó").
func padR(s string, n int) string {
	if k := utf8.RuneCountInString(s); k < n {
		return s + strings.Repeat(" ", n-k)
	}
	return s
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// StatusWord maps a finding to a Lynis status word and color.
func (o LynisOptions) StatusWord(f engine.Finding) (string, string) {
	p := lynisColors(o)
	switch f.Status {
	case engine.Pass:
		return i18n.T("st_ok"), p.green
	case engine.Fail:
		if engine.SeverityRank[f.Severity] >= engine.SeverityRank["high"] {
			return i18n.T("st_warning"), p.red
		}
		return i18n.T("st_suggestion"), p.yellow
	case engine.Skip:
		return i18n.T("st_skipped"), p.white
	}
	return i18n.T("st_error"), p.red
}

// sectionOrder follows Lynis' category order, with AurorLinux's offensive
// sections (privilege escalation, credentials) at the end.
var sectionOrder = []string{"boot", "platform", "accounts", "privileges", "auth", "filesystems", "storage",
	"network", "patching", "webserver", "ssh", "snmp", "databases", "php", "logging", "banners", "time",
	"encryption", "integrity", "malware", "filesystem", "homedirs", "kernel", "privesc", "credentials"}

var sectionKey = map[string]string{"boot": "sec_boot", "platform": "sec_frameworks", "accounts": "sec_users",
	"privileges": "sec_users", "auth": "sec_users", "filesystems": "sec_fs", "storage": "sec_storage",
	"network": "sec_network", "patching": "sec_packages", "webserver": "sec_web", "ssh": "sec_ssh",
	"snmp": "sec_snmp", "databases": "sec_db", "php": "sec_php", "logging": "sec_logging",
	"banners": "sec_banners", "time": "sec_time", "encryption": "sec_crypto", "integrity": "sec_integrity",
	"malware": "sec_malware", "filesystem": "sec_perms", "homedirs": "sec_homes", "kernel": "sec_kernel",
	"privesc": "sec_privesc", "credentials": "sec_creds"}

// SectionGroup is one "[+] Section" with its findings in execution order.
type SectionGroup struct {
	Name     string
	Plugin   bool
	Findings []engine.Finding
}

// GroupSections groups findings (in catalog order) into Lynis-like sections.
func GroupSections(ordered []engine.Finding) []SectionGroup {
	byName := map[string]*SectionGroup{}
	var names []string
	add := func(cat string, f engine.Finding) {
		key := sectionKey[cat]
		name := cat
		if key != "" {
			name = i18n.T(key)
		}
		g := byName[name]
		if g == nil {
			g = &SectionGroup{Name: name, Plugin: cat == "privesc" || cat == "credentials"}
			byName[name] = g
			names = append(names, name)
		}
		g.Findings = append(g.Findings, f)
	}
	rank := map[string]int{}
	for i, c := range sectionOrder {
		rank[c] = i
	}
	// stable: first by section rank, then catalog order
	buckets := make([][]engine.Finding, len(sectionOrder)+1)
	for _, f := range ordered {
		r, ok := rank[f.Category]
		if !ok {
			r = len(sectionOrder)
		}
		buckets[r] = append(buckets[r], f)
	}
	for _, b := range buckets {
		for _, f := range b {
			add(f.Category, f)
		}
	}
	out := make([]SectionGroup, 0, len(names))
	for _, n := range names {
		out = append(out, *byName[n])
	}
	return out
}

func checkText(f engine.Finding) string {
	if f.Check != "" {
		return f.Check
	}
	return f.Title
}

// SectionRank gives a category's position in the Lynis-like section order.
func SectionRank(cat string) int {
	for i, c := range sectionOrder {
		if c == cat {
			return i
		}
	}
	return len(sectionOrder)
}

func sectionName(cat string) (string, bool) {
	name := cat
	if key := sectionKey[cat]; key != "" {
		name = i18n.T(key)
	}
	return name, cat == "privesc" || cat == "credentials"
}

// FindingLine prints one test line (plus evidence sub-items on failures).
func (o LynisOptions) FindingLine(w io.Writer, f engine.Finding) {
	p := lynisColors(o)
	word, color := o.StatusWord(f)
	o.Display(w, 2, "- "+checkText(f), word, color)
	if f.Status == engine.Fail && !o.WarningsOnly {
		for j, e := range f.Evidence {
			if j == 3 {
				o.Display(w, 6, fmt.Sprintf("%s… +%d%s", p.gray, len(f.Evidence)-3, p.reset), "", "")
				break
			}
			o.Display(w, 4, "- "+e, "", "")
		}
	}
	if o.Verbose && f.Status == engine.Skip && f.Reason != "" && !o.WarningsOnly {
		o.Display(w, 4, "- "+f.Reason, "", "")
	}
}

func (o LynisOptions) pause(w io.Writer) {
	fmt.Fprintf(w, "\n[ %s ]\n", i18n.T("ly_press"))
	bufio.NewReader(os.Stdin).ReadString('\n')
}

// Body prints every section and its test lines from finished results.
func (o LynisOptions) Body(w io.Writer, groups []SectionGroup) {
	for i, g := range groups {
		o.Section(w, g.Name, g.Plugin)
		for _, f := range g.Findings {
			o.FindingLine(w, f)
		}
		if o.Wait && i < len(groups)-1 {
			o.pause(w)
		}
	}
}

// Stream prints sections and test lines one by one, in order, as each result
// becomes available (like Lynis, which prints every test as it runs).
// cats[i] is the category of check i; get(i) blocks until result i is ready.
func (o LynisOptions) Stream(w io.Writer, cats []string, get func(i int) engine.Finding) {
	current := ""
	for i, cat := range cats {
		name, plugin := sectionName(cat)
		if name != current {
			if current != "" && o.Wait {
				o.pause(w)
			}
			o.Section(w, name, plugin)
			current = name
		}
		o.FindingLine(w, get(i))
		o.tick(1)
	}
}

// Split returns warnings (critical/high) and suggestions (medium/low) in report order.
func (r *Report) Split() (warnings, suggestions []engine.Finding) {
	for _, f := range r.Findings {
		if f.Status != engine.Fail {
			continue
		}
		if engine.SeverityRank[f.Severity] >= engine.SeverityRank["high"] {
			warnings = append(warnings, f)
		} else {
			suggestions = append(suggestions, f)
		}
	}
	return
}

func (o LynisOptions) item(w io.Writer, p lpal, sym, symColor string, f engine.Finding) {
	fmt.Fprintf(w, "  %s%s%s %s [%s]\n", symColor, sym, p.reset, f.Title, f.ID)
	det := i18n.T("ly_details")
	sol := i18n.T("ly_solution")
	width := utf8.RuneCountInString(det)
	if n := utf8.RuneCountInString(sol); n > width {
		width = n
	}
	if len(f.Evidence) > 0 {
		for j, e := range f.Evidence {
			if j == 3 {
				fmt.Fprintf(w, "      %s %s%s%s\n", strings.Repeat(" ", width+1), p.gray, i18n.T("ly_more", len(f.Evidence)-3, f.ID), p.reset)
				break
			}
			if j == 0 {
				fmt.Fprintf(w, "    - %s : %s%s%s\n", padR(det, width), p.cyan, e, p.reset)
			} else { // continuation aligned under the first value
				fmt.Fprintf(w, "      %s   %s%s%s\n", strings.Repeat(" ", width), p.cyan, e, p.reset)
			}
		}
	} else if f.Reason != "" {
		fmt.Fprintf(w, "    - %s : %s%s%s\n", padR(det, width), p.cyan, f.Reason, p.reset)
	}
	if f.Remediation != "" {
		fmt.Fprintf(w, "    - %s : %s\n", padR(sol, width), f.Remediation)
	}
	var docs, mitre []engine.Ref
	for _, r := range f.References {
		switch r.Kind {
		case "doc", "":
			docs = append(docs, r)
		case "mitre":
			mitre = append(mitre, r)
		}
	}
	if len(docs)+len(mitre) > 0 {
		fmt.Fprintf(w, "    - %s:\n", i18n.T("ly_related"))
		for _, r := range docs {
			fmt.Fprintf(w, "      * %s: %s: %s%s%s\n", i18n.T("ly_article"), r.Label(), p.gray, r.URL, p.reset)
		}
		if len(mitre) > 0 {
			fmt.Fprintf(w, "      * %s: %s%s%s\n", mitre[0].Label(), p.gray, mitre[0].URL, p.reset)
		}
	}
	fmt.Fprintln(w)
}

// Results prints the "-[ AurorLinux Results ]-" block, follow-up, scan details and footer.
func (o LynisOptions) Results(w io.Writer, r *Report) {
	o.paced(w, 0.4, func(b io.Writer) { o.results(b, r) })
}

// paced renders into a buffer and writes it line by line (mult × Delay per
// non-empty line), so summaries scroll like the test lines instead of
// appearing all at once.
func (o LynisOptions) paced(w io.Writer, mult float64, render func(io.Writer)) {
	if o.Delay <= 0 {
		render(w)
		return
	}
	var buf bytes.Buffer
	render(&buf)
	for _, line := range strings.SplitAfter(buf.String(), "\n") {
		if line == "" {
			continue
		}
		io.WriteString(w, line)
		if strings.TrimSpace(line) != "" {
			o.tick(mult)
		}
	}
}

func (o LynisOptions) results(w io.Writer, r *Report) {
	p := lynisColors(o)
	warnings, suggestions := r.Split()
	fmt.Fprintf(w, "\n%s\n\n  -[ %sAurorLinux %s %s%s ]-\n\n", eqLine, p.white, r.Version, i18n.T("ly_results"), p.reset)

	o.graphSummary(w, r.Graph)
	if len(warnings) == 0 {
		fmt.Fprintf(w, "  %s%s%s\n\n", p.green, i18n.T("ly_no_warn"), p.reset)
	} else {
		fmt.Fprintf(w, "  %s%s%s (%d):\n  %s%s%s\n", p.red, i18n.T("ly_warnings"), p.reset, len(warnings), p.white, resultsRule, p.reset)
		for _, f := range warnings {
			o.item(w, p, "!", p.red, f)
		}
	}
	if o.WarningsOnly {
		return
	}
	if len(suggestions) == 0 {
		fmt.Fprintf(w, "  %s%s%s\n\n", p.green, i18n.T("ly_no_sugg"), p.reset)
	} else {
		fmt.Fprintf(w, "  %s%s%s (%d):\n  %s%s%s\n", p.yellow, i18n.T("ly_suggestions"), p.reset, len(suggestions), p.white, resultsRule, p.reset)
		for _, f := range suggestions {
			o.item(w, p, "*", p.yellow, f)
		}
	}

	if len(warnings)+len(suggestions)+len(r.Graph) > 0 {
		fmt.Fprintf(w, "  %s%s%s:\n  %s%s%s\n", p.cyan, i18n.T("ly_followup"), p.reset, p.white, resultsRule, p.reset)
		bullet := func(s string) { fmt.Fprintf(w, "  %s-%s %s\n", p.white, p.reset, s) }
		bullet(i18n.T("ly_fu_details"))
		if len(r.Graph) > 0 {
			bullet(i18n.T("ly_fu_graph"))
		}
		if o.LogFile != "" {
			bullet(i18n.T("ly_fu_log", o.LogFile))
		}
		if o.JSONFile != "" {
			bullet(i18n.T("ly_fu_show", o.JSONFile))
		}
		bullet(i18n.T("ly_fu_ai"))
		bullet(i18n.T("ly_fu_fix"))
		fmt.Fprintln(w)
	}

	// Security scan details
	fmt.Fprintf(w, "%s\n\n  %s%s%s:\n\n", eqLine, p.white, i18n.T("ly_scan_details"), p.reset)
	mark := func(on bool) string {
		if on {
			return "[" + p.green + "✔" + p.reset + "]"
		}
		return "[ ]"
	}
	pentest := o.Pentest || !r.Host.IsRoot
	fmt.Fprintf(w, "  %s%s%s:\n  %s %s  %s %s", p.yellow, i18n.T("ly_scan_mode"), p.reset, i18n.T("ly_mode_normal"), mark(!pentest), i18n.T("ly_mode_pentest"), mark(pentest))
	if pentest {
		if r.Host.IsRoot {
			fmt.Fprintf(w, " (%s)", i18n.T("ly_running_priv"))
		} else {
			fmt.Fprintf(w, " (%s)", i18n.T("ly_running_nonpriv"))
		}
	}
	fmt.Fprint(w, "\n\n")

	vmark := func(state int) string { // 1 V, 0 X, -1 ?
		switch state {
		case 1:
			return p.green + "V" + p.reset
		case 0:
			return p.red + "X" + p.reset
		}
		return p.yellow + "?" + p.reset
	}
	cveState := -1
	if r.Host.Platform == "linux" {
		cveState = 1
	}
	c := r.Components
	b := func(v bool) int {
		if v {
			return 1
		}
		return 0
	}
	// Lynis pads labels to fixed columns; widths are computed so Spanish labels align too.
	markRows := func(title string, rows [][2]string) {
		wd := 22
		for _, x := range rows {
			if n := utf8.RuneCountInString(x[0]); n+1 > wd {
				wd = n + 1
			}
		}
		fmt.Fprintf(w, "  %s%s%s:\n", p.yellow, title, p.reset)
		for _, x := range rows {
			fmt.Fprintf(w, "  - %s [%s]\n", padR(x[0], wd), x[1])
		}
		fmt.Fprintln(w)
	}
	markRows(i18n.T("ly_modules"), [][2]string{
		{i18n.T("ly_mod_compliance"), vmark(1)}, {i18n.T("ly_mod_audit"), vmark(1)},
		{i18n.T("ly_mod_privesc"), vmark(1)}, {i18n.T("ly_mod_vuln"), vmark(cveState)}})

	det := [][2]string{
		{i18n.T("ly_hindex"), fmt.Sprintf("%s%d%s %s", p.white, r.Score, p.reset, o.hpGraph(r.Score))},
		{i18n.T("ly_tperf"), fmt.Sprintf("%s%d%s", p.white, r.Summary.Pass+r.Summary.Fail+r.Summary.Error, p.reset)},
		{i18n.T("ly_apaths"), fmt.Sprintf("%s%s%s", p.white, r.PathsNote(), p.reset)},
		{i18n.T("ly_tskip"), fmt.Sprintf("%s%d%s", p.white, r.Summary.Skip, p.reset)},
	}
	if n := r.CapNote(); n != "" {
		det = append(det[:1], append([][2]string{{i18n.T("ly_hcap"), p.yellow + n + p.reset}}, det[1:]...)...)
	}
	wd := 15
	for _, x := range det {
		if n := utf8.RuneCountInString(x[0]); n > wd {
			wd = n
		}
	}
	fmt.Fprintf(w, "  %s%s%s:\n", p.yellow, i18n.T("ly_details_h"), p.reset)
	for _, x := range det {
		fmt.Fprintf(w, "  %s%s%s : %s\n", p.cyan, padR(x[0], wd), p.reset, x[1])
	}
	fmt.Fprintln(w)

	markRows(i18n.T("ly_components"), [][2]string{
		{i18n.T("ly_c_fw"), vmark(b(c.Firewall))}, {i18n.T("ly_c_ids"), vmark(b(c.Intrusion))},
		{i18n.T("ly_c_malware"), vmark(b(c.Malware))}})

	files := [][2]string{{i18n.T("ly_f_log"), orDash(o.LogFile)}, {i18n.T("ly_f_dat"), orDash(o.DatFile)},
		{i18n.T("ly_f_json"), orDash(o.JSONFile)}}
	wd = 33
	for _, x := range files {
		if n := utf8.RuneCountInString(x[0]); n > wd {
			wd = n
		}
	}
	fmt.Fprintf(w, "  %s%s%s:\n", p.yellow, i18n.T("ly_files"), p.reset)
	for _, x := range files {
		fmt.Fprintf(w, "  - %s : %s\n", padR(x[0], wd), x[1])
	}
	fmt.Fprintln(w)

	fmt.Fprintf(w, "%s\n\n  %sAurorLinux%s %s  ·  %s %s\n\n  %s\n  %s\n\n  %s\n\n%s\n\n", eqLine, p.white, p.reset, r.Version, i18n.T("ly_author"), orDash(o.Author),
		i18n.T("ly_tag1"), i18n.T("ly_tag2"), RepoURL, eqLine)
}

// hpGraph renders Lynis' hardening bar: 20 cells, 0 and 1 both shown as one '#'.
func (o LynisOptions) hpGraph(score int) string {
	p := lynisColors(o)
	blocks := score * 20 / 100
	if blocks < 1 {
		blocks = 1
	}
	if blocks > 20 {
		blocks = 20
	}
	c := p.green
	switch {
	case score < 50:
		c = p.red
	case score < 80:
		c = p.yellow
	}
	return "[" + c + strings.Repeat("#", blocks) + p.reset + strings.Repeat(" ", 20-blocks) + "]"
}
