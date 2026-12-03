package engine

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"aurorlinux/internal/facts"
	"aurorlinux/internal/i18n"
)

type Status string

const (
	Pass  Status = "PASS"
	Fail  Status = "FAIL"
	Skip  Status = "SKIP"
	Error Status = "ERROR"
)

func boolStatus(ok bool) Status {
	if ok {
		return Pass
	}
	return Fail
}

// Evaluate applies an assertion to collected values.
func Evaluate(a Assert, r facts.Result) (Status, string) {
	switch a.Op {
	case "exists":
		return boolStatus(r.Found), ""
	case "not_exists":
		return boolStatus(!r.Found), ""
	case "empty":
		return boolStatus(len(r.Values) == 0), ""
	case "not_empty":
		return boolStatus(len(r.Values) > 0), ""
	case "none_match", "any_match":
		re, err := regexp.Compile(a.Value)
		if err != nil {
			return Error, err.Error()
		}
		hit := false
		for _, v := range r.Values {
			if re.MatchString(v) {
				hit = true
				break
			}
		}
		if a.Op == "none_match" {
			return boolStatus(!hit), ""
		}
		return boolStatus(hit), ""
	}

	// Scalar operators work on the first value.
	if !r.Found || len(r.Values) == 0 {
		switch a.Missing {
		case "pass":
			return Pass, i18n.T("value_missing")
		case "fail":
			return Fail, i18n.T("value_missing")
		}
		return Skip, i18n.T("value_missing")
	}
	v := strings.TrimSpace(r.Values[0])

	switch a.Op {
	case "equals":
		return boolStatus(strings.EqualFold(v, a.Value)), ""
	case "not_equals":
		return boolStatus(!strings.EqualFold(v, a.Value)), ""
	case "in", "not_in":
		in := false
		for _, x := range a.Values {
			if strings.EqualFold(v, x) {
				in = true
				break
			}
		}
		if a.Op == "in" {
			return boolStatus(in), ""
		}
		return boolStatus(!in), ""
	case "regex", "not_regex":
		re, err := regexp.Compile(a.Value)
		if err != nil {
			return Error, err.Error()
		}
		if a.Op == "regex" {
			return boolStatus(re.MatchString(v)), ""
		}
		return boolStatus(!re.MatchString(v)), ""
	case "lte", "gte":
		got, err1 := parseNum(v)
		want, err2 := parseNum(a.Value)
		if err1 != nil || err2 != nil {
			return Error, fmt.Sprintf("not numeric: %q vs %q", v, a.Value)
		}
		if a.Op == "lte" {
			return boolStatus(got <= want), ""
		}
		return boolStatus(got >= want), ""
	case "mode_max":
		got, err1 := strconv.ParseUint(v, 8, 32)
		max, err2 := strconv.ParseUint(a.Value, 8, 32)
		if err1 != nil || err2 != nil {
			return Error, fmt.Sprintf("not an octal mode: %q vs %q", v, a.Value)
		}
		return boolStatus(got&^max == 0), ""
	}
	return Error, "unknown op " + a.Op
}

// parseNum accepts plain numbers and sshd-style durations (30s, 2m, 1h).
func parseNum(s string) (float64, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	mult := 1.0
	switch {
	case strings.HasSuffix(s, "s"):
		s = s[:len(s)-1]
	case strings.HasSuffix(s, "m"):
		s, mult = s[:len(s)-1], 60
	case strings.HasSuffix(s, "h"):
		s, mult = s[:len(s)-1], 3600
	}
	f, err := strconv.ParseFloat(s, 64)
	return f * mult, err
}
