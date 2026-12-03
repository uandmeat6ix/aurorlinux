package report

import (
	"fmt"
	"io"
	"strings"

	"aurorlinux/internal/facts"
	"aurorlinux/internal/graph"
	"aurorlinux/internal/i18n"
)

// NodeLabel renders a graph node for humans.
func NodeLabel(n string) string {
	switch {
	case n == facts.NodeEveryone:
		return i18n.T("gn_everyone")
	case n == facts.NodeHost:
		return i18n.T("gn_host")
	case strings.HasPrefix(n, "group:"):
		return i18n.T("gn_group", strings.TrimPrefix(n, "group:"))
	case strings.HasPrefix(n, "user:"):
		return strings.TrimPrefix(n, "user:")
	}
	return n
}

// StartsLabel joins the start principals of a path (max 4 shown).
func StartsLabel(ss []string) string {
	var l []string
	for i, s := range ss {
		if i == 4 {
			l = append(l, fmt.Sprintf("+%d", len(ss)-4))
			break
		}
		l = append(l, NodeLabel(s))
	}
	return strings.Join(l, ", ")
}

func hopText(h graph.Hop) string {
	if h.Membership {
		if h.To == facts.NodeEveryone {
			return i18n.T("ge_local")
		}
		return i18n.T("ge_member", NodeLabel(h.To))
	}
	return h.Via
}

// pathTree writes a path as an indented tree.
func pathTree(w io.Writer, p graph.Path, pal lpal, indent string) {
	fmt.Fprintf(w, "%s%s%s%s\n", indent, pal.white, StartsLabel(p.Starts), pal.reset)
	for _, h := range p.Hops {
		arrow, c := "└─▶", pal.red
		if h.Membership {
			arrow, c = "└─ ", pal.gray
		} else if h.Possible {
			c = pal.yellow
		}
		extra := ""
		if h.Possible {
			extra = " (" + i18n.T("ly_possible") + ")"
		}
		if h.Check != "" {
			extra += " " + pal.gray + "[" + h.Check + "]" + pal.reset
		}
		fmt.Fprintf(w, "%s  %s%s%s %s%s\n", indent, c, arrow, pal.reset, hopText(h), extra)
		if h.To == facts.NodeRoot || h.To == facts.NodeHost {
			fmt.Fprintf(w, "%s%s★ %s%s\n", indent, pal.red, NodeLabel(h.To), pal.reset)
		} else {
			fmt.Fprintf(w, "%s%s%s\n", indent, NodeLabel(h.To), "")
		}
	}
}

func (o LynisOptions) pathStatus(p graph.Path) (string, string) {
	pal := lynisColors(o)
	if p.Possible {
		return i18n.T("st_check"), pal.yellow
	}
	return i18n.T("st_exposed"), pal.red
}

// Graph prints the "[+] Attack graph" section (Lynis line per path + tree).
func (o LynisOptions) Graph(w io.Writer, paths []graph.Path) {
	if o.WarningsOnly {
		return
	}
	pal := lynisColors(o)
	o.Section(w, i18n.T("sec_graph"), true)
	if len(paths) == 0 {
		o.Display(w, 2, "- "+i18n.T("ly_graph_none"), i18n.T("st_ok"), pal.green)
		return
	}
	for _, p := range paths {
		word, color := o.pathStatus(p)
		o.Display(w, 2, "- "+i18n.T("ly_graph_line", StartsLabel(p.Starts), NodeLabel(p.Target), StepsLabel(p.Steps())), word, color)
		if !o.Cron {
			o.paced(w, 0.4, func(b io.Writer) { pathTree(b, p, pal, "      ") })
		}
		o.tick(1.5)
	}
}

// graphSummary is the results-block digest (before warnings).
func (o LynisOptions) graphSummary(w io.Writer, paths []graph.Path) {
	pal := lynisColors(o)
	if len(paths) == 0 {
		return
	}
	fmt.Fprintf(w, "  %s%s%s: %s\n  %s%s%s\n", pal.magenta, i18n.T("ly_paths"), pal.reset, pathsNote(paths), pal.white, resultsRule, pal.reset)
	for _, p := range paths {
		sym, c := "»", pal.red
		if p.Possible {
			c = pal.yellow
		}
		tag := ""
		if p.Possible {
			tag = " (" + i18n.T("ly_possible") + ")"
		}
		fmt.Fprintf(w, "  %s%s%s %s%s %s[%s]%s\n", c, sym, pal.reset,
			i18n.T("ly_graph_line", StartsLabel(p.Starts), NodeLabel(p.Target), StepsLabel(p.Steps())), tag,
			pal.gray, strings.Join(p.Checks(), " → "), pal.reset)
	}
	fmt.Fprintln(w)
}

// GraphText renders the graph for `show graph` and the modern view.
func GraphText(w io.Writer, paths []graph.Path, color bool) {
	o := LynisOptions{Color: color}
	pal := lynisColors(o)
	section(w, colors(color), i18n.T("sec_graph"))
	if len(paths) == 0 {
		fmt.Fprintf(w, "  %s\n", i18n.T("ly_graph_none"))
		return
	}
	for i, p := range paths {
		word, c := o.pathStatus(p)
		fmt.Fprintf(w, "\n  %s[%d]%s %s  %s[ %s ]%s\n", pal.white, i+1, pal.reset,
			i18n.T("ly_graph_line", StartsLabel(p.Starts), NodeLabel(p.Target), StepsLabel(p.Steps())), c, word, pal.reset)
		pathTree(w, p, pal, "      ")
		for _, h := range p.Hops {
			if h.Evidence != "" {
				fmt.Fprintf(w, "      %s· %s%s\n", pal.gray, h.Evidence, pal.reset)
			}
		}
	}
	fmt.Fprintln(w)
}

func pathsNote(paths []graph.Path) string {
	r := &Report{}
	r.SetGraph(paths)
	return r.PathsNote()
}

// StepsLabel is "1 step" / "N steps" (localized).
func StepsLabel(n int) string {
	if n == 1 {
		return i18n.T("step1")
	}
	return i18n.T("stepN", n)
}
