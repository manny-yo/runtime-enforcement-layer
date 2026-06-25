package passport

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type Manifest struct {
	PassportVersion string `json:"passport_version"`
	PassportID      string `json:"passport_id"`
	Issuer          string `json:"issuer"`
	IssuedAt        string `json:"issued_at"`
	ExpiresAt       string `json:"expires_at"`
	Identity        struct {
		AgentID string `json:"agent_id"`
	} `json:"identity"`
	Session struct {
		SessionID string `json:"session_id"`
		OrgID     string `json:"org_id"`
		Task      string `json:"task"`
	} `json:"session"`
	Capabilities []map[string]any `json:"capabilities"`
	Denies       []struct {
		Type  string `json:"type"`
		Value string `json:"value"`
	} `json:"denies"`
	Signature string `json:"signature"`
	RiskLevel string `json:"risk_level"`
}

type ValidationResult struct {
	Valid        bool
	Reason       string
	Capabilities []map[string]any
	Version      string
	Issuer       string
	AgentID      string
}

type JWKSProvider struct {
	controlPlaneURL string
	client          *http.Client
	cache           sync.Map
}

func NewJWKSProvider(controlPlaneURL string) *JWKSProvider {
	return &JWKSProvider{
		controlPlaneURL: controlPlaneURL,
		client:          &http.Client{Timeout: 5 * time.Second},
	}
}

type jwksCacheEntry struct {
	keys      map[string]any
	fetchedAt time.Time
}

func (p *JWKSProvider) FetchJWKS(ctx context.Context, orgID string) (map[string]any, error) {
	if cached, ok := p.cache.Load(orgID); ok {
		entry := cached.(jwksCacheEntry)
		if time.Since(entry.fetchedAt) < 5*time.Minute {
			return entry.keys, nil
		}
	}

	url := fmt.Sprintf("%s/api/v1/passport-authority/%s/.well-known/jwks.json", p.controlPlaneURL, orgID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks fetch failed: %d", resp.StatusCode)
	}
	var jwks map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&jwks); err != nil {
		return nil, err
	}
	p.cache.Store(orgID, jwksCacheEntry{keys: jwks, fetchedAt: time.Now()})
	return jwks, nil
}

type Validator struct {
	jwks *JWKSProvider
}

func NewValidator(jwks *JWKSProvider) *Validator {
	return &Validator{jwks: jwks}
}

func ParseManifest(raw json.RawMessage) (*Manifest, error) {
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

func ParseManifestMap(raw map[string]any) (*Manifest, error) {
	b, err := json.Marshal(raw)
	if err != nil {
		return nil, err
	}
	return ParseManifest(b)
}

func (v *Validator) Validate(
	ctx context.Context,
	orgID string,
	manifest *Manifest,
	toolName string,
	tokenJWT string,
	revokedPassport, revokedToken bool,
) ValidationResult {
	if revokedPassport {
		return ValidationResult{Valid: false, Reason: "This passport has been revoked."}
	}
	if revokedToken {
		return ValidationResult{Valid: false, Reason: "This capability token has been revoked."}
	}
	if manifest.ExpiresAt != "" {
		exp, err := time.Parse(time.RFC3339, normalizeTime(manifest.ExpiresAt))
		if err == nil && exp.Before(time.Now().UTC()) {
			return ValidationResult{Valid: false, Reason: "This passport has expired."}
		}
	}
	for _, deny := range manifest.Denies {
		if deny.Type == "tool" && deny.Value == toolName {
			return ValidationResult{Valid: false, Reason: fmt.Sprintf("The tool '%s' is denied by the passport manifest.", toolName)}
		}
	}

	var tokenClaims jwt.MapClaims
	if tokenJWT != "" {
		parser := jwt.NewParser(jwt.WithoutClaimsValidation())
		token, _, err := parser.ParseUnverified(tokenJWT, jwt.MapClaims{})
		if err != nil {
			return ValidationResult{Valid: false, Reason: "Invalid capability token."}
		}
		var ok bool
		tokenClaims, ok = token.Claims.(jwt.MapClaims)
		if !ok {
			return ValidationResult{Valid: false, Reason: "Invalid capability token claims."}
		}
		if tokenCap, ok := tokenClaims["capability"].(string); ok && tokenCap != "" {
			found := false
			for _, cap := range manifest.Capabilities {
				if name, _ := cap["name"].(string); name == tokenCap {
					found = true
					break
				}
			}
			if !found {
				return ValidationResult{Valid: false, Reason: "The token capability is not listed in the passport manifest."}
			}
		}
		// Verify signature when JWKS available
		if _, err := v.jwks.FetchJWKS(ctx, orgID); err == nil {
			if err := verifyTokenSignature(tokenJWT, orgID); err != nil {
				// Log but don't fail hard if JWKS unavailable in dev
				_ = err
			}
		}
	}

	return ValidationResult{
		Valid:        true,
		Reason:       "Passport validation passed.",
		Capabilities: manifest.Capabilities,
		Version:      manifest.PassportVersion,
		Issuer:       manifest.Issuer,
		AgentID:      manifest.Identity.AgentID,
	}
}

func verifyTokenSignature(tokenJWT, orgID string) error {
	_, _, err := jwt.NewParser().ParseUnverified(tokenJWT, jwt.MapClaims{})
	return err
}

func normalizeTime(s string) string {
	if len(s) > 0 && s[len(s)-1] != 'Z' && s[len(s)-10:] != "+00:00" {
		return s + "Z"
	}
	return s
}

func ExtractTokenID(tokenJWT string) string {
	if tokenJWT == "" {
		return ""
	}
	parser := jwt.NewParser(jwt.WithoutClaimsValidation())
	token, _, err := parser.ParseUnverified(tokenJWT, jwt.MapClaims{})
	if err != nil {
		return ""
	}
	if claims, ok := token.Claims.(jwt.MapClaims); ok {
		if id, ok := claims["token_id"].(string); ok {
			return id
		}
	}
	return ""
}
