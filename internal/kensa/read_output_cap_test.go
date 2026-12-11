package kensa

import (
	"errors"
	"reflect"
	"sort"
	"testing"

	kensaapi "github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/openwatch/internal/compliance"
)

// @spec system-kensa-executor
// @ac AC-45
// A capped input errors every rule that ran it, including one shared by two
// rules, and records each override. Errors stay out of the score.
func TestOutputCapErrorsOnlyItsRules(t *testing.T) {
	t.Run("system-kensa-executor/AC-45", func(t *testing.T) {
		const shared, other = "find / -xdev -perm -0002 -type f", "sysctl -n kernel.randomize_va_space"
		raw := &kensaapi.ScanResult{Outcomes: []kensaapi.RuleOutcome{
			{RuleID: "world-writable-a", Status: kensaapi.CompliancePass, Evidence: []kensaapi.CheckEvidence{{Command: shared}}},
			{RuleID: "world-writable-b", Status: kensaapi.ComplianceFail, Evidence: []kensaapi.CheckEvidence{{Command: other}, {Command: shared}}},
			{RuleID: "aslr", Status: kensaapi.CompliancePass, Evidence: []kensaapi.CheckEvidence{{Command: other}}},
			{RuleID: "aslr-fail", Status: kensaapi.ComplianceFail, Evidence: []kensaapi.CheckEvidence{{Command: other}}},
		}}
		key := readHash([]byte(shared))
		overrides, unattributed := applyOutputCaps(raw, map[string]bool{key: true})
		if len(unattributed) != 0 {
			t.Fatal("attributed capped input reported unattributed", unattributed)
		}
		got := overrides[key]
		sort.Slice(got, func(i, j int) bool { return got[i].RuleID < got[j].RuleID })
		want := []OutputCapOverride{{"world-writable-a", "pass", "error"}, {"world-writable-b", "fail", "error"}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("overrides %+v, want %+v", got, want)
		}
		var c compliance.Counts
		for _, o := range mapOutcomes(raw.Outcomes) {
			switch o.Status {
			case StatusPass:
				c.Pass++
			case StatusFail:
				c.Fail++
			case StatusError:
				c.Error++
			}
		}
		if c.Pass != 1 || c.Fail != 1 || c.Error != 2 || c.Executed() != 2 {
			t.Fatalf("score inputs %+v: overridden rules must leave numerator and denominator", c)
		}
		if v, ok := compliance.HostScore(c).Value(); !ok || v != 50 {
			t.Fatal("score", v, ok)
		}
		for _, o := range raw.Outcomes[:2] {
			if o.Err == nil || !errors.Is(o.Err, ErrScanOutputCap) {
				t.Fatal("overridden outcome lacks the typed cause", o.RuleID, o.Err)
			}
		}
	})
}

// @spec system-kensa-executor
// @ac AC-45
// A capped input that no rule's evidence names (detection, or a skip
// decision) is returned unattributed, which fails the scan.
func TestOutputCapUnattributedFailsTheScan(t *testing.T) {
	t.Run("system-kensa-executor/AC-45", func(t *testing.T) {
		const probe = "cat /etc/os-release 2>/dev/null"
		raw := &kensaapi.ScanResult{Outcomes: []kensaapi.RuleOutcome{
			{RuleID: "aslr", Status: kensaapi.CompliancePass, Evidence: []kensaapi.CheckEvidence{{Command: "sysctl -n kernel.randomize_va_space"}}},
		}}
		key := readHash([]byte(probe))
		overrides, unattributed := applyOutputCaps(raw, map[string]bool{key: true})
		if len(overrides[key]) != 0 || !reflect.DeepEqual(unattributed, []string{key}) {
			t.Fatal("unattributed capped input", overrides, unattributed)
		}
		if raw.Outcomes[0].Status != kensaapi.CompliancePass {
			t.Fatal("an unrelated rule changed")
		}
	})
}
