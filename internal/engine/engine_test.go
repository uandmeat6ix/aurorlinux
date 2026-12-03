package engine

import (
	"strings"
	"testing"

	"aurorlinux/checks"
	"aurorlinux/internal/facts"
)

func TestEmbeddedCatalogIsValid(t *testing.T) {
	cs, err := LoadFS(checks.FS)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(cs); err != nil {
		t.Fatal(err)
	}
	for _, c := range cs {
		if c.Title["es"] == "" {
			t.Errorf("%s: missing Spanish title", c.ID)
		}
		if len(c.Compliance) == 0 {
			t.Errorf("%s: no compliance mapping", c.ID)
		}
		// Every check must ship its own documentation reference(s), not only derived links.
		if len(c.References) == 0 {
			t.Errorf("%s: no references", c.ID)
		}
		for _, r := range c.References {
			if !strings.HasPrefix(r.URL, "https://") || r.Title == "" {
				t.Errorf("%s: reference needs https URL and title: %+v", c.ID, r)
			}
		}
		for _, r := range AllReferences(c) {
			if r.URL == "" {
				t.Errorf("%s: could not derive URL for %q", c.ID, r.Title)
			}
		}
	}
}

func TestDerivedURLs(t *testing.T) {
	cases := map[string]string{
		MitreURL("T1548.001"):       "https://attack.mitre.org/techniques/T1548/001/",
		MitreURL("T1110"):           "https://attack.mitre.org/techniques/T1110/",
		NIST80053URL("AC-6(2)"):     "https://csf.tools/reference/nist-sp-800-53/r5/ac/ac-6/ac-6-2/",
		NIST80053URL("SC-7"):        "https://csf.tools/reference/nist-sp-800-53/r5/sc/sc-7/",
		CSFURL("PR.AA-05"):          "https://csf.tools/reference/nist-cybersecurity-framework/v2-0/pr/pr-aa/pr-aa-05/",
		MitreURL("not-a-technique"): "",
	}
	for got, want := range cases {
		if got != want {
			t.Errorf("got %q want %q", got, want)
		}
	}
}

func TestEvaluate(t *testing.T) {
	r := func(v ...string) facts.Result { return facts.Result{Found: len(v) > 0, Values: v} }
	cases := []struct {
		name string
		a    Assert
		res  facts.Result
		want Status
	}{
		{"equals ok", Assert{Op: "equals", Value: "no"}, r("NO"), Pass},
		{"equals fail", Assert{Op: "equals", Value: "no"}, r("yes"), Fail},
		{"missing default skip", Assert{Op: "equals", Value: "no"}, r(), Skip},
		{"missing fail", Assert{Op: "equals", Value: "no", Missing: "fail"}, r(), Fail},
		{"lte duration", Assert{Op: "lte", Value: "60"}, r("2m"), Fail},
		{"lte ok", Assert{Op: "lte", Value: "4"}, r("3"), Pass},
		{"mode ok", Assert{Op: "mode_max", Value: "0644"}, r("0640"), Pass},
		{"mode fail", Assert{Op: "mode_max", Value: "0644"}, r("0666"), Fail},
		{"empty ok", Assert{Op: "empty"}, r(), Pass},
		{"empty fail", Assert{Op: "empty"}, r("/usr/bin/find"), Fail},
		{"none_match fail", Assert{Op: "none_match", Value: `^ALL:(21|23)$`}, r("LOCAL:23", "ALL:23"), Fail},
		{"none_match ok", Assert{Op: "none_match", Value: `^ALL:(21|23)$`}, r("LOCAL:23", "ALL:22"), Pass},
		{"in", Assert{Op: "in", Values: []string{"no", "prohibit-password"}}, r("prohibit-password"), Pass},
	}
	for _, c := range cases {
		if got, _ := Evaluate(c.a, c.res); got != c.want {
			t.Errorf("%s: got %s want %s", c.name, got, c.want)
		}
	}
}
