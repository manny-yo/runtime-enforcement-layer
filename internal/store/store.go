package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type Store struct {
	pool *pgxpool.Pool
}

func New(ctx context.Context, databaseURL string) (*Store, error) {
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return nil, fmt.Errorf("connect postgres: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	return &Store{pool: pool}, nil
}

func (s *Store) Close() {
	s.pool.Close()
}

type Session struct {
	SessionID       string
	Status          string
	Task            string
	AgentID         string
	PermittedTools  json.RawMessage
	ForbiddenTools  json.RawMessage
	ProfileID       *string
}

func (s *Store) FetchSession(ctx context.Context, orgID, sessionID string) (*Session, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT s.session_id, s.status, s.task, COALESCE(a.agent_id, ''), ap.permitted_tools, ap.forbidden_tools, ap.profile_id
		FROM sessions s
		LEFT JOIN agents a ON a.id = s.agent_id
		LEFT JOIN allowed_profiles ap ON ap.session_id = s.id
		WHERE s.organisation_id = $1 AND s.session_id = $2
	`, orgID, sessionID)

	var sess Session
	var profileID *string
	if err := row.Scan(&sess.SessionID, &sess.Status, &sess.Task, &sess.AgentID, &sess.PermittedTools, &sess.ForbiddenTools, &profileID); err != nil {
		return nil, err
	}
	sess.ProfileID = profileID
	return &sess, nil
}

type Passport struct {
	PassportID string
	Manifest   json.RawMessage
}

func (s *Store) FetchPassport(ctx context.Context, orgID, passportID string) (*Passport, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT passport_id, manifest FROM passports
		WHERE organisation_id = $1 AND passport_id = $2
	`, orgID, passportID)

	var p Passport
	if err := row.Scan(&p.PassportID, &p.Manifest); err != nil {
		return nil, err
	}
	return &p, nil
}

func (s *Store) IsRevoked(ctx context.Context, orgID, objectType, objectID string) (bool, error) {
	var exists bool
	err := s.pool.QueryRow(ctx, `
		SELECT EXISTS(
			SELECT 1 FROM revocations
			WHERE organisation_id = $1 AND object_type = $2 AND object_id = $3
		)
	`, orgID, objectType, objectID).Scan(&exists)
	return exists, err
}

type ToolRegistryEntry struct {
	ToolName   string
	BrokerURL  *string
	Active     bool
}

func (s *Store) FetchToolRegistry(ctx context.Context, orgID, toolName string) (*ToolRegistryEntry, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT tool_name, broker_url, active FROM tool_registry
		WHERE organisation_id = $1 AND tool_name = $2 AND active = TRUE
	`, orgID, toolName)

	var e ToolRegistryEntry
	if err := row.Scan(&e.ToolName, &e.BrokerURL, &e.Active); err != nil {
		return nil, err
	}
	return &e, nil
}

type EnforcementEvent struct {
	SessionID           string
	ActionID            string
	ToolName            string
	Parameters          map[string]any
	PassportID          *string
	TokenID             *string
	Capability          *string
	AuthorityIssuer     *string
	EnforcementDecision string
	Verdict             string
	RiskScore           float64
	Reasoning           string
	AgentID             *string
}

func (s *Store) InsertEnforcementEvent(ctx context.Context, orgID string, event EnforcementEvent) (string, error) {
	paramsJSON, err := json.Marshal(event.Parameters)
	if err != nil {
		return "", err
	}

	var eventID string
	err = s.pool.QueryRow(ctx, `
		INSERT INTO enforcement_events (
			organisation_id, session_id, action_id, tool_name, parameters,
			passport_id, token_id, capability, authority_issuer,
			enforcement_decision, verdict, risk_score, reasoning, agent_id
		) VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8, $9, $10, $11, $12, $13, $14)
		RETURNING id
	`, orgID, event.SessionID, event.ActionID, event.ToolName, string(paramsJSON),
		event.PassportID, event.TokenID, event.Capability, event.AuthorityIssuer,
		event.EnforcementDecision, event.Verdict, event.RiskScore, event.Reasoning, event.AgentID,
	).Scan(&eventID)
	return eventID, err
}

func (s *Store) CreateAlert(ctx context.Context, orgID, eventID, verdict string) error {
	if verdict != "block" && verdict != "flag" {
		return nil
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO alerts (organisation_id, enforcement_event_id, verdict)
		VALUES ($1, $2, $3)
	`, orgID, eventID, verdict)
	return err
}

type PolicyAssignment struct {
	PolicyID string
	Slug     string
}

func (s *Store) FetchPolicyAssignments(ctx context.Context, orgID, agentID, sessionID, passportDefinitionID string) ([]PolicyAssignment, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT pa.policy_id, p.slug
		FROM policy_assignments pa
		JOIN policies p ON p.id = pa.policy_id AND p.status = 'active'
		WHERE pa.organisation_id = $1
		  AND (
		    (pa.target_type = 'agent' AND pa.target_id = $2)
		    OR (pa.target_type = 'session' AND pa.target_id = $3)
		    OR (pa.target_type = 'passport_definition' AND pa.target_id = $4)
		  )
	`, orgID, agentID, sessionID, passportDefinitionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var assignments []PolicyAssignment
	for rows.Next() {
		var a PolicyAssignment
		if err := rows.Scan(&a.PolicyID, &a.Slug); err != nil {
			return nil, err
		}
		assignments = append(assignments, a)
	}
	return assignments, rows.Err()
}

type PolicyVersion struct {
	ID          string
	PolicyID    string
	Version     int
	CompiledOPA string
	CompiledAt  time.Time
}

func (s *Store) FetchLatestPolicyVersion(ctx context.Context, orgID, policyID string) (*PolicyVersion, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT id, policy_id, version, COALESCE(compiled_opa, ''), compiled_at
		FROM policy_versions
		WHERE organisation_id = $1 AND policy_id = $2
		ORDER BY version DESC
		LIMIT 1
	`, orgID, policyID)

	var pv PolicyVersion
	if err := row.Scan(&pv.ID, &pv.PolicyID, &pv.Version, &pv.CompiledOPA, &pv.CompiledAt); err != nil {
		return nil, err
	}
	return &pv, nil
}

func (s *Store) FetchOrgSlug(ctx context.Context, orgID string) (string, error) {
	var slug string
	err := s.pool.QueryRow(ctx, `SELECT slug FROM organisations WHERE id = $1`, orgID).Scan(&slug)
	return slug, err
}
