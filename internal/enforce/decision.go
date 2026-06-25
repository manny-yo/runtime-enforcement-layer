package enforce

type Decision string

const (
	DecisionAllow           Decision = "allow"
	DecisionDeny            Decision = "deny"
	DecisionFlag            Decision = "flag"
	DecisionRequireApproval Decision = "require_approval"
	DecisionSandbox         Decision = "sandbox"
)

type Result struct {
	Decision        Decision       `json:"decision"`
	Executed        bool           `json:"executed"`
	Reason          string         `json:"reason"`
	PolicyVersion   string         `json:"policy_version,omitempty"`
	PassportVersion string         `json:"passport_version,omitempty"`
	RiskScore       float64        `json:"risk_score"`
	ActionID        string         `json:"action_id"`
	EventID         string         `json:"event_id,omitempty"`
	Capability      string         `json:"capability,omitempty"`
	MutatedParams   map[string]any `json:"mutated_params,omitempty"`
	EnforcementDecision string     `json:"-"`
}

func (r Result) ToInterceptVerdict() string {
	switch r.Decision {
	case DecisionAllow:
		return "allow"
	case DecisionFlag, DecisionSandbox:
		return "flag"
	default:
		return "block"
	}
}

func (r Result) ToEnforcementDecision() string {
	if r.EnforcementDecision != "" {
		return r.EnforcementDecision
	}
	switch r.Decision {
	case DecisionAllow, DecisionSandbox:
		return "allow"
	case DecisionFlag:
		return "allow_with_flag"
	case DecisionRequireApproval:
		return "require_approval"
	default:
		return "deny"
	}
}
