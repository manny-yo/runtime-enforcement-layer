package api_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/remit-platform/runtime-enforcement-layer/internal/api"
	"github.com/remit-platform/runtime-enforcement-layer/internal/audit"
	"github.com/remit-platform/runtime-enforcement-layer/internal/enforce"
	"github.com/remit-platform/runtime-enforcement-layer/internal/passport"
	"github.com/remit-platform/runtime-enforcement-layer/internal/policy"
	"github.com/remit-platform/runtime-enforcement-layer/internal/store"
)

// Integration test — requires ScopeLock postgres. Skip if DATABASE_URL unset or unreachable.
func TestInterceptContractIntegration(t *testing.T) {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		t.Skip("DATABASE_URL not set")
	}

	ctx := t.Context()
	st, err := store.New(ctx, dbURL)
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	defer st.Close()

	jwks := passport.NewJWKSProvider(os.Getenv("CONTROL_PLANE_URL"))
	validator := passport.NewValidator(jwks)
	policyEngine := policy.NewEngine(st, 0)
	auditor, _ := audit.NewAuditor("test")
	pipeline := enforce.NewPipeline(st, validator, policyEngine, auditor, false)
	handler := api.NewHandler(pipeline)

	mux := http.NewServeMux()
	handler.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	body := map[string]any{
		"organisation_id": os.Getenv("TEST_ORG_ID"),
		"session_id":      os.Getenv("TEST_SESSION_ID"),
		"tool_name":       "crm_api",
		"parameters":      map[string]any{"method": "GET", "resource": "/v1/customers"},
	}
	if body["organisation_id"] == "" || body["session_id"] == "" {
		t.Skip("TEST_ORG_ID and TEST_SESSION_ID required for integration test")
	}

	b, _ := json.Marshal(body)
	resp, err := http.Post(srv.URL+"/v1/intercept", "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status: %d", resp.StatusCode)
	}

	var result map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	data, ok := result["data"].(map[string]any)
	if !ok {
		t.Fatalf("missing data wrapper: %+v", result)
	}
	for _, key := range []string{"action_id", "verdict", "risk_score", "reasoning", "executed"} {
		if _, ok := data[key]; !ok {
			t.Fatalf("missing key %s in intercept response", key)
		}
	}
}

func TestHealthEndpoint(t *testing.T) {
	handler := api.NewHandler(nil)
	mux := http.NewServeMux()
	handler.Register(mux)
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status: %d", w.Code)
	}
}
