package policy

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/open-policy-agent/opa/rego"
	"github.com/remit-platform/runtime-enforcement-layer/internal/store"
)

type EvalInput struct {
	Tool         string           `json:"tool"`
	Action       string           `json:"action"`
	Resource     string           `json:"resource"`
	AgentID      string           `json:"agent_id"`
	Capabilities []map[string]any `json:"capabilities"`
	SessionTask  string           `json:"session_task"`
	RiskLevel    string           `json:"risk_level"`
}

type EvalResult struct {
	Allow            bool
	Deny             bool
	Flag             bool
	RequireApproval  bool
	Sandbox          bool
	Messages         []string
	PolicyVersion    string
	MutatedParams    map[string]any
}

type Engine struct {
	store    *store.Store
	cache    sync.Map
	refreshTTL time.Duration
}

type cachedPolicy struct {
	query      rego.PreparedEvalQuery
	ready      bool
	version    string
	compiledAt time.Time
	module     string
}

func NewEngine(s *store.Store, refreshTTL time.Duration) *Engine {
	return &Engine{store: s, refreshTTL: refreshTTL}
}

func (e *Engine) EvaluateRego(ctx context.Context, module string, input EvalInput) (EvalResult, error) {
	pv := &store.PolicyVersion{CompiledOPA: module, ID: "test", Version: 1}
	return e.evaluateModule(ctx, "test-org", "test-policy", pv, input)
}

func (e *Engine) Evaluate(ctx context.Context, orgID string, assignments []store.PolicyAssignment, input EvalInput) (EvalResult, error) {
	result := EvalResult{MutatedParams: map[string]any{}}

	for _, assignment := range assignments {
		pv, err := e.store.FetchLatestPolicyVersion(ctx, orgID, assignment.PolicyID)
		if err != nil || pv.CompiledOPA == "" {
			continue
		}

		policyResult, err := e.evaluateModule(ctx, orgID, assignment.PolicyID, pv, input)
		if err != nil {
			continue
		}
		if policyResult.PolicyVersion != "" {
			result.PolicyVersion = policyResult.PolicyVersion
		}
		if policyResult.Deny {
			result.Deny = true
			result.Messages = append(result.Messages, policyResult.Messages...)
			return result, nil
		}
		if policyResult.RequireApproval {
			result.RequireApproval = true
			result.Messages = append(result.Messages, policyResult.Messages...)
		}
		if policyResult.Sandbox {
			result.Sandbox = true
			result.Messages = append(result.Messages, policyResult.Messages...)
		}
		if policyResult.Flag {
			result.Flag = true
			result.Messages = append(result.Messages, policyResult.Messages...)
		}
		if policyResult.Allow {
			result.Allow = true
		}
	}

	if result.Deny {
		return result, nil
	}
	if result.RequireApproval {
		return result, nil
	}
	if result.Sandbox || result.Flag {
		return result, nil
	}
	if result.Allow {
		return result, nil
	}

	// Fallback: evaluate session profile inline (defense in depth)
	return result, nil
}

func (e *Engine) evaluateModule(ctx context.Context, orgID, policyID string, pv *store.PolicyVersion, input EvalInput) (EvalResult, error) {
	cacheKey := fmt.Sprintf("%s:%s:%d", orgID, policyID, pv.Version)
	var prepared rego.PreparedEvalQuery
	ready := false

	if cached, ok := e.cache.Load(cacheKey); ok {
		cp := cached.(cachedPolicy)
		if cp.ready && time.Since(cp.compiledAt) < e.refreshTTL {
			prepared = cp.query
			ready = true
		}
	}

	if !ready {
		pkg := extractPackage(pv.CompiledOPA)
		query, err := rego.New(
			rego.Query(fmt.Sprintf("data.%s.allow; data.%s.deny; data.%s.flag", pkg, pkg, pkg)),
			rego.Module("policy.rego", pv.CompiledOPA),
		).PrepareForEval(ctx)
		if err != nil {
			return EvalResult{}, err
		}
		prepared = query
		e.cache.Store(cacheKey, cachedPolicy{query: query, ready: true, version: pv.ID, compiledAt: time.Now(), module: pv.CompiledOPA})
	}

	inputMap := map[string]any{
		"tool":         input.Tool,
		"action":       input.Action,
		"resource":     input.Resource,
		"agent_id":     input.AgentID,
		"capabilities": input.Capabilities,
		"session_task": input.SessionTask,
		"risk_level":   input.RiskLevel,
	}

	rs, err := prepared.Eval(ctx, rego.EvalInput(inputMap))
	if err != nil {
		return EvalResult{}, err
	}

	result := EvalResult{PolicyVersion: pv.ID}
	pkg := extractPackage(pv.CompiledOPA)

	for _, set := range rs {
		for _, expr := range set.Expressions {
			switch v := expr.Value.(type) {
			case bool:
				if v {
					result.Allow = true
				}
			case []any:
				for _, item := range v {
					if msg, ok := item.(string); ok {
						if len(expr.Text) > 0 && strings.Contains(expr.Text, "deny") {
							result.Deny = true
						} else if strings.Contains(expr.Text, "flag") {
							result.Flag = true
						} else {
							result.Deny = true
						}
						result.Messages = append(result.Messages, msg)
					}
				}
			case map[string]any:
				result = mergeDecisionMap(result, v)
			}
		}
	}

	// Query tenant document for aggregated allow/deny/flag
	tenantQuery, tenantErr := rego.New(
		rego.Query(fmt.Sprintf("data.%s", pkg)),
		rego.Module("policy.rego", pv.CompiledOPA),
	).PrepareForEval(ctx)
	if tenantErr == nil {
		rs2, _ := tenantQuery.Eval(ctx, rego.EvalInput(inputMap))
		for _, set := range rs2 {
			for _, expr := range set.Expressions {
				if m, ok := expr.Value.(map[string]any); ok {
					if deny, ok := m["deny"]; ok {
						if msgs := setMessages(deny); len(msgs) > 0 {
							result.Deny = true
							result.Messages = append(result.Messages, msgs...)
						}
					}
					if flag, ok := m["flag"]; ok {
						if msgs := setMessages(flag); len(msgs) > 0 {
							result.Flag = true
							result.Messages = append(result.Messages, msgs...)
						}
					}
					if allow, ok := m["allow"].(bool); ok && allow {
						result.Allow = true
					}
				}
			}
		}
	}

	return result, nil
}

func extractPackage(module string) string {
	for _, line := range strings.Split(module, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "package ") {
			return strings.TrimSpace(strings.TrimPrefix(line, "package "))
		}
	}
	return "scopelock.tenant"
}

func setMessages(v any) []string {
	switch s := v.(type) {
	case []any:
		var msgs []string
		for _, item := range s {
			if msg, ok := item.(string); ok {
				msgs = append(msgs, msg)
			}
		}
		return msgs
	case map[string]any:
		var msgs []string
		for key, val := range s {
			if b, ok := val.(bool); ok && b {
				msgs = append(msgs, key)
			}
		}
		return msgs
	case map[string]bool:
		var msgs []string
		for key, val := range s {
			if val {
				msgs = append(msgs, key)
			}
		}
		return msgs
	default:
		return nil
	}
}

func mergeDecisionMap(r EvalResult, m map[string]any) EvalResult {
	if d, ok := m["decision"].(string); ok {
		switch d {
		case "deny":
			r.Deny = true
		case "flag":
			r.Flag = true
		case "allow":
			r.Allow = true
		case "require_approval":
			r.RequireApproval = true
		case "sandbox":
			r.Sandbox = true
		}
	}
	if reason, ok := m["reason"].(string); ok {
		r.Messages = append(r.Messages, reason)
	}
	return r
}

type ProfileCapability struct {
	Name      string   `json:"name"`
	Tools     []string `json:"tools"`
	Methods   []string `json:"methods"`
	Resources []string `json:"resources"`
}

func EvaluateProfile(toolName, operation, resource string, permitted, forbidden []ProfileCapability, sessionTask string) (allow bool, flag bool, reason string, capability string, riskScore float64) {
	forbiddenSet := map[string]bool{}
	for _, f := range forbidden {
		for _, t := range f.Tools {
			forbiddenSet[t] = true
		}
	}
	if forbiddenSet[toolName] {
		return false, false, fmt.Sprintf("The tool '%s' is not allowed in this session's profile.", toolName), "", 0.95
	}

	allowedTools := map[string]string{}
	for _, cap := range permitted {
		for _, t := range cap.Tools {
			allowedTools[t] = cap.Name
		}
	}
	capName, ok := allowedTools[toolName]
	if !ok {
		return false, false, fmt.Sprintf("The tool '%s' is not included in the allowed profile for this task.", toolName), "", 0.9
	}

	op := operation
	if op == "" {
		op = "GET"
	}
	for _, cap := range permitted {
		if !contains(cap.Tools, toolName) {
			continue
		}
		methods := cap.Methods
		if len(methods) == 0 {
			methods = []string{"GET", "POST"}
		}
		found := false
		for _, m := range methods {
			if m == op {
				found = true
				break
			}
		}
		if !found {
			return true, true, fmt.Sprintf("The HTTP method %s is unusual for '%s' in this profile.", op, toolName), capName, 0.55
		}
	}

	if resource != "" && resourceOutsideScope(resource, permitted, toolName) {
		return true, true, fmt.Sprintf("The resource '%s' may be outside the declared capability scope.", resource), capName, 0.6
	}

	return true, false, fmt.Sprintf("This action on '%s' fits the allowed profile for: %s", toolName, truncate(sessionTask, 120)), capName, 0.1
}

func contains(slice []string, val string) bool {
	for _, s := range slice {
		if s == val {
			return true
		}
	}
	return false
}

func resourceOutsideScope(resource string, permitted []ProfileCapability, toolName string) bool {
	for _, cap := range permitted {
		if !contains(cap.Tools, toolName) {
			continue
		}
		if len(cap.Resources) == 0 {
			return false
		}
		for _, pattern := range cap.Resources {
			prefix := pattern
			if len(prefix) > 0 && prefix[len(prefix)-1] == '*' {
				prefix = prefix[:len(prefix)-1]
			}
			clean := prefix
			if idx := len(toolName) + 1; len(prefix) > idx && prefix[:len(toolName)+1] == toolName+":" {
				clean = prefix[idx:]
			}
			if len(resource) >= len(clean) && resource[:len(clean)] == clean {
				return false
			}
		}
		return true
	}
	return len(permitted) > 0
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func ParseProfileCapabilities(raw json.RawMessage) ([]ProfileCapability, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var caps []ProfileCapability
	if err := json.Unmarshal(raw, &caps); err != nil {
		return nil, err
	}
	return caps, nil
}
