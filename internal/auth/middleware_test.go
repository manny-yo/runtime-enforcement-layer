package auth_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/remit-platform/runtime-enforcement-layer/internal/auth"
)

func TestMiddlewareHealthBypass(t *testing.T) {
	mw := auth.NewMiddleware(true, false, "")
	called := false
	handler := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if !called {
		t.Fatal("health should bypass mTLS check")
	}
}

func TestMiddlewareRequiresMTLS(t *testing.T) {
	mw := auth.NewMiddleware(true, false, "")
	handler := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/v1/enforce", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestSignRequest(t *testing.T) {
	body := map[string]string{"tool": "crm_api"}
	sig, err := auth.SignRequest(body, "secret")
	if err != nil {
		t.Fatal(err)
	}
	if sig == "" {
		t.Fatal("expected signature")
	}
}
