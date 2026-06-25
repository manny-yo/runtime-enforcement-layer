package action_test

import (
	"testing"

	"github.com/remit-platform/runtime-enforcement-layer/internal/action"
)

func TestFromIntercept(t *testing.T) {
	act := action.FromIntercept(action.InterceptRequest{
		ToolName: "crm_api",
		Parameters: map[string]any{
			"method":   "post",
			"resource": "/v1/customers",
		},
	}, "fetch customer data")

	if act.Tool != "crm_api" {
		t.Fatalf("tool: %s", act.Tool)
	}
	if act.Operation != "POST" {
		t.Fatalf("operation: %s", act.Operation)
	}
	if act.Resource != "/v1/customers" {
		t.Fatalf("resource: %s", act.Resource)
	}
	if act.Intent != "fetch customer data" {
		t.Fatalf("intent: %s", act.Intent)
	}
}

func TestOperationToAction(t *testing.T) {
	cases := map[string]string{
		"GET":    "read",
		"DELETE": "delete",
		"POST":   "write",
	}
	for op, expected := range cases {
		if got := action.OperationToAction(op); got != expected {
			t.Fatalf("%s -> %s, want %s", op, got, expected)
		}
	}
}
