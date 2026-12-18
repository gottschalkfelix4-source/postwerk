package api

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"postwerk/internal/store"
)

func TestPendingSendAPI(t *testing.T) {
	e := newAuthEnv(t)
	cookie := e.login(t, "")
	ctx := t.Context()
	s := e.s.Store
	path := "/api/mail/send/pending"
	rec := e.do(t, "POST", "/api/mail/send", map[string]any{"to": []string{"other@example.test"}, "text": "test body", "subject": "test"}, cookie)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"pending":true`) {
		t.Fatal(rec.Code, rec.Body.String())
	}
	items, err := s.PendingSends(ctx, e.acct.ID)
	if err != nil || len(items) != 1 || items[0].State != "waiting" {
		t.Fatal(items, err)
	}
	base := fmt.Sprintf("%s/%d", path, items[0].ID)
	if r := e.do(t, "GET", base+"/raw", nil, cookie); r.Code != 404 {
		t.Fatal(r.Code)
	}
	if r := e.do(t, "POST", base+"/undo", nil, cookie); r.Code != 200 {
		t.Fatal(r.Code)
	}
	p := store.PendingSend{AccountID: e.acct.ID, From: e.acct.Email, Rcpts: []string{"to@example.test"}, Raw: []byte("private body"), SendAt: time.Now()}
	if err := s.SavePendingSend(ctx, &p); err != nil {
		t.Fatal(err)
	}
	id, _, err := s.ClaimPending(ctx)
	if err != nil {
		t.Fatal(err)
	}
	base = fmt.Sprintf("%s/%d", path, id)
	if r := e.do(t, "POST", base+"/undo", nil, cookie); r.Code != 404 {
		t.Fatal("already claimed", r.Code)
	}
	if err := s.FailPending(ctx, id); err != nil {
		t.Fatal(err)
	}
	if r := e.do(t, "GET", path, nil, cookie); r.Code != 200 || !strings.Contains(r.Body.String(), `"state":"failed"`) || strings.Contains(r.Body.String(), "private") {
		t.Fatal(r.Code, r.Body.String())
	}
	if r := e.do(t, "GET", base+"/raw", nil, cookie); r.Code != 200 || r.Body.String() != "private body" || r.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(r.Code, r.Body.String())
	}
	if r := e.do(t, "DELETE", base, nil, cookie); r.Code != 200 {
		t.Fatal(r.Code)
	}
}

func TestAdminResetTOTPRevokesAccess(t *testing.T) {
	e := newAuthEnv(t)
	ctx := t.Context()
	s := e.s.Store
	role := "admin"
	id := e.acct.ID
	if err := s.UpdateAccount(ctx, id, store.AccountPatch{Role: &role}); err != nil {
		t.Fatal(err)
	}
	cookie := e.login(t, "")
	if _, err := s.CreateAppPassword(ctx, id, "client", "hash"); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceRecoveryCodes(ctx, id, []string{"recovery"}); err != nil {
		t.Fatal(err)
	}
	if r := e.do(t, "PATCH", fmt.Sprintf("/api/admin/accounts/%d", id), map[string]bool{"resetTotp": true}, cookie); r.Code != 200 {
		t.Fatal(r.Code, r.Body.String())
	}
	if r := e.do(t, "GET", "/api/auth/me", nil, cookie); r.Code != 401 {
		t.Fatal("old session", r.Code)
	}
	if n, err := s.CountRecoveryCodes(ctx, id); err != nil || n != 0 {
		t.Fatal(n, err)
	}
	if n, err := s.CountAppPasswords(ctx, id); err != nil || n != 0 {
		t.Fatal(n, err)
	}
}
