package main

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"postwerk/internal/config"
	"postwerk/internal/store"
)

type testSubmitter struct {
	calls int
	err   error
}

func (f *testSubmitter) Submit(context.Context, *store.Account, string, []string, []byte, bool) (*store.Message, error) {
	f.calls++
	return nil, f.err
}

func TestPendingOutcome(t *testing.T) {
	ctx := t.Context()
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	a := &store.Account{Email: "a@example.test", Role: "user", PasswordHash: "x"}
	if err = s.CreateAccount(ctx, a); err != nil {
		t.Fatal(err)
	}
	for _, fail := range []bool{false, true} {
		p := store.PendingSend{AccountID: a.ID, From: a.Email, Rcpts: []string{"to@example.test"}, Raw: []byte("body"), SendAt: time.Now()}
		if err := s.SavePendingSend(ctx, &p); err != nil {
			t.Fatal(err)
		}
		id, owner, err := s.ClaimPending(ctx)
		if err != nil {
			t.Fatal(err)
		}
		f := &testSubmitter{}
		if fail {
			f.err = errors.New("temporary failure")
		}
		submitPending(ctx, s, f, slog.Default(), id, owner)
		if f.calls != 1 {
			t.Fatal(f.calls)
		}
		list, err := s.PendingSends(ctx, a.ID)
		if err != nil {
			t.Fatal(err)
		}
		if fail {
			if len(list) != 1 || list[0].State != "failed" {
				t.Fatal(list)
			}
		} else if len(list) != 0 {
			t.Fatal(list)
		}
		if _, _, err := s.ClaimPending(ctx); !errors.Is(err, store.ErrNotFound) {
			t.Fatal("duplicate send", err)
		}
	}
}

func TestCLIResetRevokesCredentials(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	s, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	a := &store.Account{Email: "test@example.test", PasswordHash: "old", Role: "admin"}
	if err = s.CreateAccount(ctx, a); err != nil {
		t.Fatal(err)
	}
	if err = s.CreateSession(ctx, "session", a.ID, time.Hour, "ip", "ua"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.CreateAppPassword(ctx, a.ID, "test", "hash"); err != nil {
		t.Fatal(err)
	}
	if err = s.ReplaceRecoveryCodes(ctx, a.ID, []string{"code"}); err != nil {
		t.Fatal(err)
	}
	if err = resetPassword(ctx, &config.Config{DataDir: dir}, a.Email, "a-long-new-password"); err != nil {
		t.Fatal(err)
	}
	if n, err := s.CountRecoveryCodes(ctx, a.ID); err != nil || n != 0 {
		t.Fatal(n, err)
	}
	if n, err := s.CountAppPasswords(ctx, a.ID); err != nil || n != 0 {
		t.Fatal(n, err)
	}
	if sessions, err := s.ListSessions(ctx, a.ID); err != nil || len(sessions) != 0 {
		t.Fatal(sessions, err)
	}
}
