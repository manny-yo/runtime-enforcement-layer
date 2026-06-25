package passport_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/remit-platform/runtime-enforcement-layer/internal/passport"
)

func TestValidateExpiredPassport(t *testing.T) {
	v := passport.NewValidator(passport.NewJWKSProvider("http://localhost:3001"))
	expired := time.Now().UTC().Add(-1 * time.Hour).Format(time.RFC3339)
	manifest := &passport.Manifest{
		PassportVersion: "1.0",
		ExpiresAt:       expired,
		Capabilities:    []map[string]any{{"name": "read_crm"}},
	}
	result := v.Validate(context.Background(), "org", manifest, "crm_api", "", false, false)
	if result.Valid {
		t.Fatal("expected expired passport to be invalid")
	}
}

func TestValidateDenyTool(t *testing.T) {
	v := passport.NewValidator(passport.NewJWKSProvider("http://localhost:3001"))
	manifest := &passport.Manifest{
		PassportVersion: "1.0",
		Denies: []struct {
			Type  string `json:"type"`
			Value string `json:"value"`
		}{{Type: "tool", Value: "text_generation"}},
		Capabilities: []map[string]any{{"name": "read_crm"}},
	}
	result := v.Validate(context.Background(), "org", manifest, "text_generation", "", false, false)
	if result.Valid {
		t.Fatal("expected denied tool to be invalid")
	}
}

func TestParseManifest(t *testing.T) {
	raw := json.RawMessage(`{"passport_version":"1.0","passport_id":"ppt_1","identity":{"agent_id":"agent_1"},"session":{"session_id":"s1","org_id":"o1","task":"t"},"capabilities":[],"signature":"sig"}`)
	m, err := passport.ParseManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	if m.PassportID != "ppt_1" {
		t.Fatalf("passport_id: %s", m.PassportID)
	}
}
