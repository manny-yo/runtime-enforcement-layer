package remit

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

type Action struct {
	AgentID     string         `json:"agent_id"`
	Intent      string         `json:"intent"`
	Tool        string         `json:"tool"`
	Operation   string         `json:"operation"`
	Resource    string         `json:"resource"`
	Params      map[string]any `json:"params"`
	RiskContext map[string]any `json:"risk_context"`
}

type Config struct {
	GatewayURL    string
	OrgID         string
	SessionID     string
	PassportID    string
	TokenJWT      string
	TLSCertFile   string
	TLSKeyFile    string
	TLSCAFile     string
	SigningSecret string
	HTTPClient    *http.Client
}

type EnforceResult struct {
	Decision        string         `json:"decision"`
	Executed        bool           `json:"executed"`
	Reason          string         `json:"reason"`
	PolicyVersion   string         `json:"policy_version"`
	PassportVersion string         `json:"passport_version"`
	RiskScore       float64        `json:"risk_score"`
	ActionID        string         `json:"action_id"`
	EventID         string         `json:"event_id"`
	MutatedParams   map[string]any `json:"mutated_params"`
}

type InterceptResult struct {
	ActionID   string  `json:"action_id"`
	Verdict    string  `json:"verdict"`
	RiskScore  float64 `json:"risk_score"`
	Reasoning  string  `json:"reasoning"`
	Executed   bool    `json:"executed"`
	EventID    string  `json:"event_id"`
	Capability string  `json:"capability"`
}

type ViolationError struct {
	Reason    string
	Verdict   string
	RiskScore float64
}

func (e *ViolationError) Error() string {
	return e.Reason
}

type Client struct {
	cfg    Config
	client *http.Client
}

func NewClient(cfg Config) (*Client, error) {
	client := cfg.HTTPClient
	if client == nil {
		var err error
		client, err = buildHTTPClient(cfg.TLSCertFile, cfg.TLSKeyFile, cfg.TLSCAFile)
		if err != nil {
			return nil, err
		}
	}
	return &Client{cfg: cfg, client: client}, nil
}

func buildHTTPClient(certFile, keyFile, caFile string) (*http.Client, error) {
	if certFile == "" && keyFile == "" && caFile == "" {
		return &http.Client{Timeout: 10 * time.Second}, nil
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if certFile != "" && keyFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, err
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	if caFile != "" {
		caPEM, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(caPEM)
		tlsCfg.RootCAs = pool
	}
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tlsCfg},
	}, nil
}

func (c *Client) Enforce(ctx context.Context, action Action) (*EnforceResult, error) {
	body := map[string]any{
		"action":          action,
		"organisation_id": c.cfg.OrgID,
		"session_id":      c.cfg.SessionID,
		"passport_id":     c.cfg.PassportID,
		"token_jwt":       c.cfg.TokenJWT,
	}
	var result EnforceResult
	if err := c.post(ctx, "/v1/enforce", body, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

func (c *Client) Intercept(ctx context.Context, tool string, params map[string]any) (*InterceptResult, error) {
	body := map[string]any{
		"organisation_id": c.cfg.OrgID,
		"session_id":      c.cfg.SessionID,
		"tool_name":       tool,
		"parameters":      params,
		"passport_id":     c.cfg.PassportID,
		"token_jwt":       c.cfg.TokenJWT,
	}
	var resp struct {
		Data InterceptResult `json:"data"`
	}
	if err := c.post(ctx, "/v1/intercept", body, &resp); err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

func (r *EnforceResult) Execute(fn func() error) error {
	if !r.Executed {
		return &ViolationError{Reason: r.Reason, Verdict: r.Decision, RiskScore: r.RiskScore}
	}
	return fn()
}

func (r *InterceptResult) Execute(fn func() error) error {
	if !r.Executed {
		return &ViolationError{Reason: r.Reasoning, Verdict: r.Verdict, RiskScore: r.RiskScore}
	}
	return fn()
}

func (c *Client) post(ctx context.Context, path string, body any, out any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	url := strings.TrimSuffix(c.cfg.GatewayURL, "/") + path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.cfg.SigningSecret != "" {
		req.Header.Set("X-Remit-Signature", signBody(b, c.cfg.SigningSecret))
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("gateway error %d: %s", resp.StatusCode, string(data))
	}
	return json.Unmarshal(data, out)
}

func signBody(data []byte, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(data)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}
