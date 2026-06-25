package enforce_test

import (
	"testing"

	"github.com/remit-platform/runtime-enforcement-layer/internal/enforce"
)

func TestDecisionMapping(t *testing.T) {
	cases := []struct {
		decision enforce.Decision
		verdict  string
		executed bool
	}{
		{enforce.DecisionAllow, "allow", true},
		{enforce.DecisionFlag, "flag", true},
		{enforce.DecisionSandbox, "flag", true},
		{enforce.DecisionDeny, "block", false},
		{enforce.DecisionRequireApproval, "block", false},
	}

	for _, c := range cases {
		r := enforce.Result{Decision: c.decision, Executed: c.executed}
		if r.ToInterceptVerdict() != c.verdict {
			t.Fatalf("decision %s -> verdict %s, want %s", c.decision, r.ToInterceptVerdict(), c.verdict)
		}
	}
}
