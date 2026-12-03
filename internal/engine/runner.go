package engine

import (
	"fmt"
	"sync"

	"aurorlinux/internal/facts"
	"aurorlinux/internal/i18n"
)

// Finding is a localized, evaluated check.
type Finding struct {
	ID          string              `json:"id"`
	Title       string              `json:"title"`
	Check       string              `json:"check,omitempty"`
	Description string              `json:"description,omitempty"`
	Severity    string              `json:"severity"`
	Category    string              `json:"category"`
	Status      Status              `json:"status"`
	Reason      string              `json:"reason,omitempty"`
	Evidence    []string            `json:"evidence,omitempty"`
	Offensive   Offensive           `json:"offensive"`
	Compliance  map[string][]string `json:"compliance,omitempty"`
	Remediation string              `json:"remediation,omitempty"`
	Script      string              `json:"script,omitempty"`
	References  []Ref               `json:"references,omitempty"`
}

// Options tune a run.
type Options struct {
	Workers    int
	IgnoreWhen bool // evaluate every check even if its `when` condition is not met
}

// Runner evaluates checks in parallel but lets callers consume results in
// input order as soon as each one is ready (Lynis-like sequential output).
type Runner struct {
	out  []Finding
	done []chan struct{}
	wg   sync.WaitGroup
}

// Start launches the evaluation. Jobs are dispatched in input order, so the
// first checks tend to finish first and streaming output flows naturally.
func Start(checks []Check, st *facts.Store, opt Options) *Runner {
	workers := opt.Workers
	if workers < 1 {
		workers = 1
	}
	r := &Runner{out: make([]Finding, len(checks)), done: make([]chan struct{}, len(checks))}
	for i := range r.done {
		r.done[i] = make(chan struct{})
	}
	jobs := make(chan int)
	for w := 0; w < workers; w++ {
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			for i := range jobs {
				r.out[i] = runOne(checks[i], st, opt)
				close(r.done[i])
			}
		}()
	}
	go func() {
		for i := range checks {
			jobs <- i
		}
		close(jobs)
	}()
	return r
}

// Get blocks until result i is ready.
func (r *Runner) Get(i int) Finding {
	<-r.done[i]
	return r.out[i]
}

// Wait blocks until every result is ready and returns them in input order.
func (r *Runner) Wait() []Finding {
	r.wg.Wait()
	return r.out
}

// Run evaluates checks with a pool of workers; output order matches input.
func Run(checks []Check, st *facts.Store, opt Options) []Finding {
	return Start(checks, st, opt).Wait()
}

// NewFinding returns a localized finding for c with no status yet.
func NewFinding(c Check) Finding {
	return Finding{
		ID: c.ID, Title: c.Title.String(), Check: c.CheckText.String(), Description: c.Description.String(),
		Severity: c.Severity, Category: c.Category, Offensive: c.Offensive,
		Compliance: c.Compliance, Remediation: c.Remediation.Text.String(),
		Script: c.Remediation.Script, References: AllReferences(c),
	}
}

func runOne(c Check, st *facts.Store, opt Options) (f Finding) {
	f = NewFinding(c)
	defer func() {
		if r := recover(); r != nil {
			f.Status, f.Reason = Error, fmt.Sprint(r)
		}
	}()
	// Precondition: only an explicit FAIL disables the check; if the condition
	// itself cannot be evaluated we stay conservative and run the check.
	if c.When != nil && !opt.IgnoreWhen {
		if s, _ := Evaluate(c.When.Assert, st.Collect(c.When.Source)); s == Fail {
			f.Status, f.Reason = Skip, i18n.T("cond_unmet", c.When.Reason.String())
			return
		}
	}
	if c.RequiresRoot && !st.IsRoot {
		f.Status, f.Reason = Skip, i18n.T(facts.SkipRoot)
		return
	}
	res := st.Collect(c.Source)
	switch {
	case res.Err != nil:
		f.Status, f.Reason = Error, res.Err.Error()
		return
	case res.Skip != "":
		f.Status = Skip
		if res.SkipArg != "" {
			f.Reason = i18n.T(res.Skip, res.SkipArg)
		} else {
			f.Reason = i18n.T(res.Skip)
		}
		return
	}
	f.Status, f.Reason = Evaluate(c.Assert, res)
	f.Evidence = truncate(res.Values, 15, 300)
	overrideSeverity(&f, res)
	return
}

// overrideSeverity lets a probe lower (or raise) the severity of a failed
// finding, e.g. PE-SYSD-002 drops to low when only system accounts can
// exploit it.
func overrideSeverity(f *Finding, res facts.Result) {
	if res.Severity != "" && f.Status == Fail {
		f.Severity = res.Severity
	}
}

func truncate(in []string, maxItems, maxLen int) []string {
	var out []string
	for i, v := range in {
		if i == maxItems {
			out = append(out, fmt.Sprintf("… (+%d)", len(in)-maxItems))
			break
		}
		if len(v) > maxLen {
			v = v[:maxLen] + "…"
		}
		out = append(out, v)
	}
	return out
}
