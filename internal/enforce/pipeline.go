package enforce

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"

	"github.com/remit-platform/runtime-enforcement-layer/internal/action"
	"github.com/remit-platform/runtime-enforcement-layer/internal/audit"
	"github.com/remit-platform/runtime-enforcement-layer/internal/passport"
	"github.com/remit-platform/runtime-enforcement-layer/internal/policy"
	"github.com/remit-platform/runtime-enforcement-layer/internal/store"
)

type Request struct {
	OrganisationID   string
	SessionID        string
	PassportID       string
	TokenJWT         string
	ActionID         string
	Action           action.Action
	PassportManifest map[string]any
}

type Pipeline struct {
	store     *store.Store
	passport  *passport.Validator
	policy    *policy.Engine
	auditor   *audit.Auditor
	requirePassport bool
}

func NewPipeline(s *store.Store, pv *passport.Validator, pe *policy.Engine, a *audit.Auditor, requirePassport bool) *Pipeline {
	return &Pipeline{
		store:           s,
		passport:        pv,
		policy:          pe,
		auditor:         a,
		requirePassport: requirePassport,
	}
}

func (p *Pipeline) Enforce(ctx context.Context, req Request) (Result, error) {
	actionID := req.ActionID
	if actionID == "" {
		actionID = "act_" + randomID(16)
	}

	spanCtx, span := p.auditor.StartSpan(ctx, req.Action, actionID)
	defer span.End()

	sess, err := p.store.FetchSession(ctx, req.OrganisationID, req.SessionID)
	if err != nil {
		return p.block(actionID, "Session not found.", 1.0), nil
	}
	if sess.Status != "active" {
		return p.block(actionID, "Session is not active.", 1.0), nil
	}

	if req.Action.AgentID == "" {
		req.Action.AgentID = sess.AgentID
	}
	if req.Action.Intent == "" {
		req.Action.Intent = sess.Task
	}

	var manifest *passport.Manifest
	var tokenID string
	var authorityIssuer string
	var passportVersion string

	if req.PassportID != "" || p.requirePassport {
		if req.PassportID == "" {
			return p.block(actionID, "Passport required but not provided.", 1.0), nil
		}

		if req.PassportManifest != nil {
			manifest, err = passport.ParseManifestMap(req.PassportManifest)
		} else {
			pp, err := p.store.FetchPassport(ctx, req.OrganisationID, req.PassportID)
			if err != nil {
				return p.block(actionID, "Passport not found.", 1.0), nil
			}
			manifest, err = passport.ParseManifest(pp.Manifest)
		}
		if err != nil {
			return p.block(actionID, "Invalid passport manifest.", 1.0), nil
		}

		revokedPassport, _ := p.store.IsRevoked(ctx, req.OrganisationID, "passport", req.PassportID)
		tokenID = passport.ExtractTokenID(req.TokenJWT)
		revokedToken := false
		if tokenID != "" {
			revokedToken, _ = p.store.IsRevoked(ctx, req.OrganisationID, "token", tokenID)
		}

		pvResult := p.passport.Validate(ctx, req.OrganisationID, manifest, req.Action.Tool, req.TokenJWT, revokedPassport, revokedToken)
		authorityIssuer = manifest.Issuer
		passportVersion = manifest.PassportVersion
		if !pvResult.Valid {
			result := p.block(actionID, pvResult.Reason, 1.0)
			result.PassportVersion = passportVersion
			p.record(spanCtx, req, result, sess, req.PassportID, tokenID, authorityIssuer, nil)
			return result, nil
		}
	}

	toolEntry, err := p.store.FetchToolRegistry(ctx, req.OrganisationID, req.Action.Tool)
	if err != nil || toolEntry == nil {
		reason := fmt.Sprintf("Tool '%s' is not registered (deny by default).", req.Action.Tool)
		result := p.block(actionID, reason, 1.0)
		result.PassportVersion = passportVersion
		p.record(spanCtx, req, result, sess, req.PassportID, tokenID, authorityIssuer, nil)
		return result, nil
	}
	_ = toolEntry

	permitted, _ := policy.ParseProfileCapabilities(sess.PermittedTools)
	forbidden, _ := policy.ParseProfileCapabilities(sess.ForbiddenTools)

	op := action.NormalizeOperation(req.Action.Operation)
	profileAllow, profileFlag, profileReason, capability, riskScore := policy.EvaluateProfile(
		req.Action.Tool, op, req.Action.Resource, permitted, forbidden, sess.Task,
	)

	var capabilities []map[string]any
	riskLevel := "medium"
	if manifest != nil {
		capabilities = manifest.Capabilities
		if manifest.RiskLevel != "" {
			riskLevel = manifest.RiskLevel
		}
	}

	assignments, _ := p.store.FetchPolicyAssignments(ctx, req.OrganisationID, sess.AgentID, req.SessionID, "")
	policyResult, _ := p.policy.Evaluate(ctx, req.OrganisationID, assignments, policy.EvalInput{
		Tool:         req.Action.Tool,
		Action:       action.OperationToAction(op),
		Resource:     req.Action.Resource,
		AgentID:      req.Action.AgentID,
		Capabilities: capabilities,
		SessionTask:  sess.Task,
		RiskLevel:    riskLevel,
	})

	result := Result{
		ActionID:        actionID,
		PassportVersion: passportVersion,
		PolicyVersion:   policyResult.PolicyVersion,
		Capability:      capability,
		MutatedParams:   policyResult.MutatedParams,
	}

	// Policy deny takes precedence
	if policyResult.Deny {
		result.Decision = DecisionDeny
		result.Executed = false
		result.Reason = joinMessages(policyResult.Messages, "Denied by policy.")
		result.RiskScore = 1.0
		result.EnforcementDecision = "deny"
		p.record(spanCtx, req, result, sess, req.PassportID, tokenID, authorityIssuer, nil)
		return result, nil
	}
	if policyResult.RequireApproval {
		result.Decision = DecisionRequireApproval
		result.Executed = false
		result.Reason = joinMessages(policyResult.Messages, "Action requires approval.")
		result.RiskScore = 0.85
		result.EnforcementDecision = "require_approval"
		p.record(spanCtx, req, result, sess, req.PassportID, tokenID, authorityIssuer, nil)
		return result, nil
	}
	if policyResult.Sandbox {
		result.Decision = DecisionSandbox
		result.Executed = true
		result.Reason = joinMessages(policyResult.Messages, "Action routed to sandbox.")
		result.RiskScore = 0.5
		result.EnforcementDecision = "allow"
		p.record(spanCtx, req, result, sess, req.PassportID, tokenID, authorityIssuer, nil)
		return result, nil
	}
	if policyResult.Flag {
		result.Decision = DecisionFlag
		result.Executed = true
		result.Reason = joinMessages(policyResult.Messages, "Flagged by policy.")
		result.RiskScore = 0.55
		result.EnforcementDecision = "allow_with_flag"
		p.record(spanCtx, req, result, sess, req.PassportID, tokenID, authorityIssuer, nil)
		return result, nil
	}

	// Profile evaluation
	if !profileAllow {
		result.Decision = DecisionDeny
		result.Executed = false
		result.Reason = profileReason
		result.RiskScore = riskScore
		result.EnforcementDecision = "deny"
		p.record(spanCtx, req, result, sess, req.PassportID, tokenID, authorityIssuer, nil)
		return result, nil
	}
	if profileFlag {
		result.Decision = DecisionFlag
		result.Executed = true
		result.Reason = profileReason
		result.RiskScore = riskScore
		result.Capability = capability
		result.EnforcementDecision = "allow_with_flag"
		p.record(spanCtx, req, result, sess, req.PassportID, tokenID, authorityIssuer, nil)
		return result, nil
	}

	if policyResult.Allow {
		result.Decision = DecisionAllow
		result.Executed = true
		result.Reason = joinMessages(policyResult.Messages, profileReason)
		result.RiskScore = riskScore
		result.EnforcementDecision = "allow"
	} else {
		result.Decision = DecisionAllow
		result.Executed = true
		result.Reason = profileReason
		result.RiskScore = riskScore
		result.EnforcementDecision = "allow"
	}

	p.record(spanCtx, req, result, sess, req.PassportID, tokenID, authorityIssuer, nil)
	return result, nil
}

func (p *Pipeline) block(actionID, reason string, risk float64) Result {
	return Result{
		ActionID:            actionID,
		Decision:            DecisionDeny,
		Executed:            false,
		Reason:              reason,
		RiskScore:           risk,
		EnforcementDecision: "deny",
	}
}

func (p *Pipeline) record(ctx context.Context, req Request, result Result, sess *store.Session, passportID, tokenID, issuer string, params map[string]any) {
	if params == nil {
		params = req.Action.Params
	}
	var pp, tid, cap, iss, agentID *string
	if passportID != "" {
		pp = &passportID
	}
	if tokenID != "" {
		tid = &tokenID
	}
	if result.Capability != "" {
		cap = &result.Capability
	}
	if issuer != "" {
		iss = &issuer
	}
	if sess.AgentID != "" {
		agentID = &sess.AgentID
	}

	eventID, err := p.store.InsertEnforcementEvent(ctx, req.OrganisationID, store.EnforcementEvent{
		SessionID:           req.SessionID,
		ActionID:            result.ActionID,
		ToolName:            req.Action.Tool,
		Parameters:          params,
		PassportID:          pp,
		TokenID:             tid,
		Capability:          cap,
		AuthorityIssuer:     iss,
		EnforcementDecision: result.ToEnforcementDecision(),
		Verdict:             result.ToInterceptVerdict(),
		RiskScore:           result.RiskScore,
		Reasoning:           result.Reason,
		AgentID:             agentID,
	})
	if err == nil {
		result.EventID = eventID
		_ = p.store.CreateAlert(ctx, req.OrganisationID, eventID, result.ToInterceptVerdict())
	}
	p.auditor.RecordDecision(ctx, req.Action, audit.DecisionRecord{
		Decision:        string(result.Decision),
		PolicyVersion:   result.PolicyVersion,
		PassportVersion: result.PassportVersion,
		RiskScore:       result.RiskScore,
		Executed:        result.Executed,
		EventID:         result.EventID,
	})
}

func joinMessages(msgs []string, fallback string) string {
	if len(msgs) == 0 {
		return fallback
	}
	return msgs[0]
}

func randomID(n int) string {
	b := make([]byte, n/2+1)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)[:n]
}
