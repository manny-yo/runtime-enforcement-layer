package main

import (
	"context"
	"fmt"
	"log"

	"github.com/remit-platform/runtime-enforcement-layer/pkg/remit"
)

func main() {
	client, err := remit.NewClient(remit.Config{
		GatewayURL:  "http://localhost:8443",
		OrgID:       "your-org-uuid",
		SessionID:   "sess_example",
		PassportID:  "ppt_example",
		TLSCertFile: "infra/certs/client.crt",
		TLSKeyFile:  "infra/certs/client.key",
		TLSCAFile:   "infra/certs/ca.crt",
	})
	if err != nil {
		log.Fatal(err)
	}

	// New Action API
	result, err := client.Enforce(context.Background(), remit.Action{
		Tool:      "crm_api",
		Operation: "GET",
		Resource:  "/v1/customers",
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Decision: %s executed=%v reason=%s\n", result.Decision, result.Executed, result.Reason)

	err = result.Execute(func() error {
		fmt.Println("Tool would execute here")
		return nil
	})
	if err != nil {
		log.Fatal(err)
	}

	// ScopeLock-compatible intercept API
	intercept, err := client.Intercept(context.Background(), "crm_api", map[string]any{
		"method":   "GET",
		"resource": "/v1/customers",
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Verdict: %s executed=%v\n", intercept.Verdict, intercept.Executed)
}
