package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"

	"github.com/remit-platform/runtime-enforcement-layer/internal/action"
	"github.com/remit-platform/runtime-enforcement-layer/internal/enforce"
)

type Sidecar struct {
	upstream *url.URL
	pipeline *enforce.Pipeline
	orgID    string
	sessionID string
	passportID string
	tokenJWT  string
}

func NewSidecar(upstreamURL string, pipeline *enforce.Pipeline, orgID, sessionID, passportID, tokenJWT string) (*Sidecar, error) {
	u, err := url.Parse(upstreamURL)
	if err != nil {
		return nil, err
	}
	return &Sidecar{
		upstream:   u,
		pipeline:   pipeline,
		orgID:      orgID,
		sessionID:  sessionID,
		passportID: passportID,
		tokenJWT:   tokenJWT,
	}, nil
}

func (s *Sidecar) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	toolName := r.Header.Get("X-Remit-Tool")
	if toolName == "" {
		toolName = "http_proxy"
	}

	body, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(body))

	params := map[string]any{
		"method":   r.Method,
		"resource": r.URL.Path,
		"body":     string(body),
	}
	if ct := r.Header.Get("Content-Type"); ct != "" {
		params["content_type"] = ct
	}

	act := action.Action{
		Tool:      toolName,
		Operation: r.Method,
		Resource:  r.URL.Path,
		Params:    params,
	}

	result, err := s.pipeline.Enforce(r.Context(), enforce.Request{
		OrganisationID: s.orgID,
		SessionID:      s.sessionID,
		PassportID:     s.passportID,
		TokenJWT:       s.tokenJWT,
		Action:         act,
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !result.Executed {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error":     "blocked",
			"verdict":   result.ToInterceptVerdict(),
			"reasoning": result.Reason,
		})
		return
	}

	proxy := httputil.NewSingleHostReverseProxy(s.upstream)
	proxy.Director = func(req *http.Request) {
		req.URL.Scheme = s.upstream.Scheme
		req.URL.Host = s.upstream.Host
		req.Host = s.upstream.Host
		if !strings.HasPrefix(req.URL.Path, "/") {
			req.URL.Path = "/" + req.URL.Path
		}
	}
	proxy.ServeHTTP(w, r)
}
