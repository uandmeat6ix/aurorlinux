package report

import "strings"

// Glyphs in the FIGlet "standard" style, 5 rows each, composed at runtime so
// every row stays aligned.
var glyphs = map[rune][5]string{
	'A': {"    _    ", "   / \\   ", "  / _ \\  ", " / ___ \\ ", "/_/   \\_\\"},
	'u': {"       ", " _   _ ", "| | | |", "| |_| |", " \\__,_|"},
	'r': {"      ", " _ __ ", "| '__|", "| |   ", "|_|   "},
	'o': {"       ", "  ___  ", " / _ \\ ", "| (_) |", " \\___/ "},
	'L': {" _     ", "| |    ", "| |    ", "| |___ ", "|_____|"},
	'i': {" _ ", "(_)", "| |", "| |", "|_|"},
	'n': {"       ", " _ __  ", "| '_ \\ ", "| | | |", "|_| |_|"},
	'x': {"      ", "__  __", "\\ \\/ /", " >  < ", "/_/\\_\\"},
}

// ASCIIArt renders text with the glyph table (unknown runes are skipped).
func ASCIIArt(text string) []string {
	rows := make([]string, 5)
	for _, r := range text {
		g, ok := glyphs[r]
		if !ok {
			continue
		}
		w := 0
		for _, s := range g {
			if len(s) > w {
				w = len(s)
			}
		}
		for i, s := range g {
			rows[i] += s + strings.Repeat(" ", w-len(s))
		}
	}
	for i := range rows {
		rows[i] = strings.TrimRight(rows[i], " ")
	}
	return rows
}
