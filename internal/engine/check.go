// Package engine loads declarative YAML checks and evaluates them in parallel.
package engine

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"aurorlinux/internal/facts"
	"aurorlinux/internal/i18n"

	"gopkg.in/yaml.v3"
)

type Offensive struct {
	Privesc     bool      `yaml:"privesc" json:"privesc"`
	Lateral     bool      `yaml:"lateral" json:"lateral"`
	Persistence bool      `yaml:"persistence" json:"persistence"`
	Mitre       []string  `yaml:"mitre" json:"mitre,omitempty"`
	Note        i18n.Text `yaml:"note" json:"note,omitempty"`
}

func (o Offensive) Any() bool { return o.Privesc || o.Lateral || o.Persistence }

type Remediation struct {
	Text   i18n.Text `yaml:"text"`
	Script string    `yaml:"script"`
}

type Assert struct {
	Op      string   `yaml:"op" json:"op"`
	Value   string   `yaml:"value,omitempty" json:"value,omitempty"`
	Values  []string `yaml:"values,omitempty" json:"values,omitempty"`
	Missing string   `yaml:"missing,omitempty" json:"missing,omitempty"` // pass|fail|skip (default skip)
}

// Condition gates a check: it is only evaluated when the condition passes.
type Condition struct {
	Source facts.Source `yaml:"source"`
	Assert Assert       `yaml:"assert"`
	Reason i18n.Text    `yaml:"reason"`
}

type Check struct {
	ID           string              `yaml:"id"`
	When         *Condition          `yaml:"when"`
	Title        i18n.Text           `yaml:"title"`
	CheckText    i18n.Text           `yaml:"check"` // Lynis-style test line ("OpenSSH option: X")
	Description  i18n.Text           `yaml:"description"`
	Platforms    []string            `yaml:"platforms"`
	Severity     string              `yaml:"severity"`
	Category     string              `yaml:"category"`
	RequiresRoot bool                `yaml:"requires_root"`
	Source       facts.Source        `yaml:"source"`
	Assert       Assert              `yaml:"assert"`
	Offensive    Offensive           `yaml:"offensive"`
	Compliance   map[string][]string `yaml:"compliance"`
	Remediation  Remediation         `yaml:"remediation"`
	References   []Ref               `yaml:"references"`
	File         string              `yaml:"-"`
}

// Applies reports whether the check targets the given GOOS.
func (c Check) Applies(goos string) bool {
	if len(c.Platforms) == 0 {
		return true
	}
	for _, p := range c.Platforms {
		if p == goos || (p == "macos" && goos == "darwin") {
			return true
		}
	}
	return false
}

var SeverityRank = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
var SeverityWeight = map[string]int{"info": 0, "low": 1, "medium": 3, "high": 6, "critical": 10}

var validOps = map[string]bool{
	"exists": true, "not_exists": true, "empty": true, "not_empty": true,
	"equals": true, "not_equals": true, "in": true, "not_in": true,
	"regex": true, "not_regex": true, "lte": true, "gte": true, "mode_max": true,
	"none_match": true, "any_match": true,
}

// LoadFS loads every *.yaml/*.yml file in fsys; each file holds a list of checks.
func LoadFS(fsys fs.FS) ([]Check, error) {
	var all []Check
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !(strings.HasSuffix(p, ".yaml") || strings.HasSuffix(p, ".yml")) {
			return nil
		}
		b, err := fs.ReadFile(fsys, p)
		if err != nil {
			return err
		}
		var cs []Check
		if err := yaml.Unmarshal(b, &cs); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		for i := range cs {
			cs[i].File = p
		}
		all = append(all, cs...)
		return nil
	})
	return all, err
}

func LoadDir(dir string) ([]Check, error) { return LoadFS(os.DirFS(dir)) }

// Merge returns base with checks from extra added, replacing same IDs.
func Merge(base, extra []Check) []Check {
	idx := map[string]int{}
	for i, c := range base {
		idx[c.ID] = i
	}
	for _, c := range extra {
		if i, ok := idx[c.ID]; ok {
			base[i] = c
		} else {
			idx[c.ID] = len(base)
			base = append(base, c)
		}
	}
	return base
}

// Validate reports every schema problem at once.
func Validate(cs []Check) error {
	var errs []error
	seen := map[string]string{}
	for _, c := range cs {
		where := fmt.Sprintf("%s [%s]", c.File, c.ID)
		if c.ID == "" {
			errs = append(errs, fmt.Errorf("%s: missing id", c.File))
		}
		if prev, ok := seen[c.ID]; ok {
			errs = append(errs, fmt.Errorf("%s: duplicate id (also in %s)", where, prev))
		}
		seen[c.ID] = c.File
		if c.Title.String() == "" {
			errs = append(errs, fmt.Errorf("%s: missing title", where))
		}
		if _, ok := SeverityRank[c.Severity]; !ok {
			errs = append(errs, fmt.Errorf("%s: invalid severity %q", where, c.Severity))
		}
		if !facts.SourceTypes[c.Source.Type] {
			errs = append(errs, fmt.Errorf("%s: invalid source type %q", where, c.Source.Type))
		}
		if !validOps[c.Assert.Op] {
			errs = append(errs, fmt.Errorf("%s: invalid assert op %q", where, c.Assert.Op))
		}
		if c.Source.Type == "probe" && !facts.ProbeNames()[c.Source.Key] {
			errs = append(errs, fmt.Errorf("%s: unknown probe %q", where, c.Source.Key))
		}
		if c.When != nil {
			if !facts.SourceTypes[c.When.Source.Type] {
				errs = append(errs, fmt.Errorf("%s: invalid when.source type %q", where, c.When.Source.Type))
			}
			if !validOps[c.When.Assert.Op] {
				errs = append(errs, fmt.Errorf("%s: invalid when.assert op %q", where, c.When.Assert.Op))
			}
		}
		switch c.Assert.Missing {
		case "", "pass", "fail", "skip":
		default:
			errs = append(errs, fmt.Errorf("%s: invalid missing %q", where, c.Assert.Missing))
		}
	}
	return errors.Join(errs...)
}
