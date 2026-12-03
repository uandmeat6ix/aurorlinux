package engine

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// Ref is a reference attached to a finding.
// Kind: "doc" (hand-written in the check), "mitre", "nist80053", "nistcsf" (derived automatically).
type Ref struct {
	Title string `yaml:"title" json:"title"`
	URL   string `yaml:"url" json:"url"`
	Kind  string `yaml:"-" json:"kind"`
}

// UnmarshalYAML accepts either a bare URL or {title, url}.
func (r *Ref) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*r = Ref{URL: n.Value}
		return nil
	}
	type plain Ref
	var p plain
	if err := n.Decode(&p); err != nil {
		return err
	}
	*r = Ref(p)
	return nil
}

// UnmarshalJSON accepts either a string (older reports) or an object.
func (r *Ref) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		*r = Ref{URL: s, Kind: "doc"}
		return nil
	}
	type plain Ref
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	*r = Ref(p)
	return nil
}

// Label returns the title, or the URL host when no title was given.
func (r Ref) Label() string {
	if r.Title != "" {
		return r.Title
	}
	if u, err := url.Parse(r.URL); err == nil && u.Host != "" {
		return u.Host
	}
	return r.URL
}

var (
	reMitre = regexp.MustCompile(`^T(\d{4})(?:\.(\d{3}))?$`)
	reNIST  = regexp.MustCompile(`^([A-Z]{2})-(\d+)(?:\((\d+)\))?$`)
	reCSF   = regexp.MustCompile(`^([A-Z]{2})\.([A-Z]{2})-(\d{2})$`)
)

// MitreURL: T1548.001 → https://attack.mitre.org/techniques/T1548/001/
func MitreURL(id string) string {
	m := reMitre.FindStringSubmatch(id)
	if m == nil {
		return ""
	}
	u := "https://attack.mitre.org/techniques/T" + m[1] + "/"
	if m[2] != "" {
		u += m[2] + "/"
	}
	return u
}

// NIST80053URL: AC-6(2) → https://csf.tools/reference/nist-sp-800-53/r5/ac/ac-6/ac-6-2/
func NIST80053URL(id string) string {
	m := reNIST.FindStringSubmatch(id)
	if m == nil {
		return ""
	}
	fam := strings.ToLower(m[1])
	base := fam + "-" + m[2]
	u := "https://csf.tools/reference/nist-sp-800-53/r5/" + fam + "/" + base + "/"
	if m[3] != "" {
		u += base + "-" + m[3] + "/"
	}
	return u
}

// CSFURL: PR.AA-05 → https://csf.tools/reference/nist-cybersecurity-framework/v2-0/pr/pr-aa/pr-aa-05/
func CSFURL(id string) string {
	m := reCSF.FindStringSubmatch(id)
	if m == nil {
		return ""
	}
	fn, cat := strings.ToLower(m[1]), strings.ToLower(m[2])
	return "https://csf.tools/reference/nist-cybersecurity-framework/v2-0/" +
		fn + "/" + fn + "-" + cat + "/" + fn + "-" + cat + "-" + m[3] + "/"
}

// AllReferences returns the check's own references followed by links derived
// from its MITRE techniques and NIST mappings (ISO 27001 has no public per-control page).
func AllReferences(c Check) []Ref {
	var out []Ref
	seen := map[string]bool{}
	add := func(r Ref) {
		if r.URL == "" || seen[r.URL] {
			return
		}
		seen[r.URL] = true
		out = append(out, r)
	}
	for _, r := range c.References {
		r.Kind = "doc"
		add(r)
	}
	for _, t := range c.Offensive.Mitre {
		add(Ref{Title: "MITRE ATT&CK " + t, URL: MitreURL(t), Kind: "mitre"})
	}
	for _, n := range c.Compliance["nist80053"] {
		add(Ref{Title: "NIST SP 800-53 r5 " + n, URL: NIST80053URL(n), Kind: "nist80053"})
	}
	for _, n := range c.Compliance["nistcsf"] {
		add(Ref{Title: "NIST CSF 2.0 " + n, URL: CSFURL(n), Kind: "nistcsf"})
	}
	return out
}
