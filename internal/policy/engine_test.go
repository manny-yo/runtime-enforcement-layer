package policy_test

import (
	"testing"

	"github.com/remit-platform/runtime-enforcement-layer/internal/policy"
)

func TestEvaluateProfileAllow(t *testing.T) {
	permitted := []policy.ProfileCapability{
		{Name: "read_crm", Tools: []string{"crm_api"}, Methods: []string{"GET"}},
	}
	allow, flag, _, cap, _ := policy.EvaluateProfile("crm_api", "GET", "/v1/customers", permitted, nil, "read customers")
	if !allow || flag {
		t.Fatalf("expected allow without flag")
	}
	if cap != "read_crm" {
		t.Fatalf("capability: %s", cap)
	}
}

func TestEvaluateProfileBlockForbidden(t *testing.T) {
	forbidden := []policy.ProfileCapability{
		{Tools: []string{"text_generation"}},
	}
	allow, _, reason, _, _ := policy.EvaluateProfile("text_generation", "POST", "", nil, forbidden, "task")
	if allow {
		t.Fatalf("expected block, got allow")
	}
	if reason == "" {
		t.Fatal("expected reason")
	}
}

func TestEvaluateProfileFlagUnusualMethod(t *testing.T) {
	permitted := []policy.ProfileCapability{
		{Name: "read_crm", Tools: []string{"crm_api"}, Methods: []string{"GET"}},
	}
	allow, flag, _, _, _ := policy.EvaluateProfile("crm_api", "DELETE", "/v1/customers", permitted, nil, "task")
	if !allow || !flag {
		t.Fatal("expected allow with flag for unusual method")
	}
}

func TestEvaluateOPAFinancePolicy(t *testing.T) {
	rego := `package scopelock.tenant.finance
import future.keywords.if
default allow := false
deny[msg] if {
    input.tool == "crm_api"
    input.action == "write"
    msg := "CRM write denied"
}
allow if {
    input.tool == "crm_api"
    input.action == "read"
}`

	engine := policy.NewEngine(nil, 0)
	ctx := t.Context()
	result, err := engine.EvaluateRego(ctx, rego, policy.EvalInput{
		Tool: "crm_api", Action: "read", Resource: "/v1/customers",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Deny {
		t.Fatal("read should be allowed")
	}

	result, err = engine.EvaluateRego(ctx, rego, policy.EvalInput{
		Tool: "crm_api", Action: "write", Resource: "/v1/customers",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !result.Deny {
		t.Fatal("write should be denied")
	}
}
