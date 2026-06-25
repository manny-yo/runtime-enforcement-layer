package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/remit-platform/runtime-enforcement-layer/internal/action"
	"github.com/remit-platform/runtime-enforcement-layer/internal/enforce"
)

type Proxy struct {
	pipeline   *enforce.Pipeline
	upstream   string
	orgID      string
	sessionID  string
	passportID string
	tokenJWT   string
	client     *http.Client
}

func NewProxy(pipeline *enforce.Pipeline, upstream, orgID, sessionID, passportID, tokenJWT string) *Proxy {
	return &Proxy{
		pipeline:   pipeline,
		upstream:   strings.TrimSuffix(upstream, "/"),
		orgID:      orgID,
		sessionID:  sessionID,
		passportID: passportID,
		tokenJWT:   tokenJWT,
		client:     &http.Client{},
	}
}

type jsonRPCRequest struct {
	JSONRPC string         `json:"jsonrpc"`
	ID      any            `json:"id"`
	Method  string         `json:"method"`
	Params  map[string]any `json:"params"`
}

type jsonRPCResponse struct {
	JSONRPC string `json:"jsonrpc"`
	ID      any    `json:"id"`
	Result  any    `json:"result,omitempty"`
	Error   any    `json:"error,omitempty"`
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	var req jsonRPCRequest
	if err := json.Unmarshal(body, &req); err != nil {
		p.forward(w, r, body)
		return
	}

	if req.Method == "tools/call" {
		if blocked := p.enforceToolCall(r.Context(), w, req); blocked {
			return
		}
	}

	p.forward(w, r, body)
}

func (p *Proxy) enforceToolCall(ctx context.Context, w http.ResponseWriter, req jsonRPCRequest) bool {
	toolName, _ := req.Params["name"].(string)
	arguments, _ := req.Params["arguments"].(map[string]any)
	if arguments == nil {
		arguments = map[string]any{}
	}

	op := "CALL"
	if m, ok := arguments["method"].(string); ok {
		op = m
	}
	resource := ""
	if r, ok := arguments["resource"].(string); ok {
		resource = r
	}

	act := action.Action{
		Tool:      toolName,
		Operation: op,
		Resource:  resource,
		Params:    arguments,
	}

	result, err := p.pipeline.Enforce(ctx, enforce.Request{
		OrganisationID: p.orgID,
		SessionID:      p.sessionID,
		PassportID:     p.passportID,
		TokenJWT:       p.tokenJWT,
		Action:         act,
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return true
	}
	if !result.Executed {
		w.Header().Set("Content-Type", "application/json")
		resp := jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]string{{
					"type": "text",
					"text": fmt.Sprintf(`{"error":"blocked","verdict":"%s","reasoning":"%s"}`, result.ToInterceptVerdict(), result.Reason),
				}},
				"isError": true,
			},
		}
		_ = json.NewEncoder(w).Encode(resp)
		return true
	}
	return false
}

func (p *Proxy) forward(w http.ResponseWriter, r *http.Request, body []byte) {
	if p.upstream == "" {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, p.upstream, bytes.NewReader(body))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	req.Header = r.Header.Clone()
	resp, err := p.client.Do(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}
