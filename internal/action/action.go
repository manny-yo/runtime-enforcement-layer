package action

import (
	"strings"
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

type InterceptRequest struct {
	OrganisationID string         `json:"organisation_id"`
	SessionID      string         `json:"session_id"`
	ToolName       string         `json:"tool_name"`
	Parameters     map[string]any `json:"parameters"`
	PassportID     string         `json:"passport_id,omitempty"`
	TokenJWT       string         `json:"token_jwt,omitempty"`
	ActionID       string         `json:"action_id,omitempty"`
}

type EnforceRequest struct {
	Action           Action         `json:"action"`
	OrganisationID   string         `json:"organisation_id"`
	SessionID        string         `json:"session_id"`
	PassportID       string         `json:"passport_id,omitempty"`
	PassportManifest map[string]any `json:"passport_manifest,omitempty"`
	TokenJWT         string         `json:"token_jwt,omitempty"`
	ActionID         string         `json:"action_id,omitempty"`
}

func FromIntercept(req InterceptRequest, intent string) Action {
	params := req.Parameters
	if params == nil {
		params = map[string]any{}
	}
	op := "GET"
	if m, ok := params["method"].(string); ok && m != "" {
		op = strings.ToUpper(m)
	}
	resource := ""
	if r, ok := params["resource"].(string); ok {
		resource = r
	} else if u, ok := params["url"].(string); ok {
		resource = u
	}
	return Action{
		Tool:      req.ToolName,
		Operation: op,
		Resource:  resource,
		Intent:    intent,
		Params:    params,
	}
}

func NormalizeOperation(op string) string {
	if op == "" {
		return "GET"
	}
	return strings.ToUpper(op)
}

func OperationToAction(op string) string {
	switch strings.ToUpper(op) {
	case "GET", "HEAD", "OPTIONS":
		return "read"
	case "POST", "PUT", "PATCH":
		return "write"
	case "DELETE":
		return "delete"
	default:
		return strings.ToLower(op)
	}
}
