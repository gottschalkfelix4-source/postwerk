package store

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func TestPendingClaimOrCancel(t *testing.T) {
	s, a := newOpsStore(t)
	ctx := t.Context()
	var last int64
	for range 10 {
		p := PendingSend{AccountID: a.ID, From: a.Email, Rcpts: []string{"to@example.test"}, Raw: []byte("private body"), SendAt: time.Now()}
		if err := s.SavePendingSend(ctx, &p); err != nil {
			t.Fatal(err)
		}
		if p.ID <= last {
			t.Fatal("reused id")
		}
		last = p.ID
		var raw []byte
		if err := s.DB.QueryRow("SELECT raw FROM pending_sends WHERE id=?", p.ID).Scan(&raw); err != nil || bytes.Contains(raw, p.Raw) {
			t.Fatal("not sealed", err)
		}
		if err := s.DeletePendingSend(ctx, a.ID+1, p.ID, "waiting"); !errors.Is(err, ErrNotFound) {
			t.Fatal("cross-account undo", err)
		}
		cancelled := make(chan error, 1)
		go func() { cancelled <- s.DeletePendingSend(ctx, a.ID, p.ID, "waiting") }()
		id, owner, claim := s.ClaimPending(ctx)
		undo := <-cancelled
		if claim == nil {
			if !errors.Is(undo, ErrNotFound) || owner != a.ID || id != p.ID {
				t.Fatal("claim and undo", undo)
			}
			if err := s.RecoverPending(ctx); err != nil {
				t.Fatal(err)
			}
			got, err := s.PendingMessage(ctx, id, owner, "failed")
			if err != nil || !bytes.Equal(got.Raw, p.Raw) {
				t.Fatal("recovery", err)
			}
			if err := s.DeletePendingSend(ctx, owner, id, "failed"); err != nil {
				t.Fatal(err)
			}
		} else if undo != nil || !errors.Is(claim, ErrNotFound) {
			t.Fatal(undo, claim)
		}
	}
}

func TestPendingLegacyAndTampering(t *testing.T) {
	s, a := newOpsStore(t)
	ctx := t.Context()
	if _, err := s.DB.Exec("INSERT INTO pending_sends(account_id,from_addr,rcpts,raw,created_at,send_at) VALUES(?,?,'[]','legacy',0,0)", a.ID, a.Email); err != nil {
		t.Fatal(err)
	}
	if err := s.sealLegacyPending(ctx); err != nil {
		t.Fatal(err)
	}
	id, owner, err := s.ClaimPending(ctx)
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.PendingMessage(ctx, id, owner, "sending")
	if err != nil || string(p.Raw) != "legacy" {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec("UPDATE pending_sends SET rcpts='[\"changed@example.test\"]'"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PendingMessage(ctx, id, owner, "sending"); err == nil {
		t.Fatal("changed envelope accepted")
	}
}

func TestFinishSubmission(t *testing.T) {
	s, a := newOpsStore(t)
	ctx := t.Context()
	inbox, _ := s.MailboxByRole(ctx, a.ID, "inbox")
	drafts, _ := s.MailboxByRole(ctx, a.ID, "drafts")
	original := putMessage(t, s, a, inbox, "original")
	draft := putMessage(t, s, a, drafts, "draft")
	if err := s.FinishSubmission(ctx, a.ID, original.ID, draft.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetMessage(ctx, a.ID, draft.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("draft not deleted", err)
	}
	if err := s.FinishSubmission(ctx, a.ID, 0, original.ID); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetMessage(ctx, a.ID, original.ID)
	if err != nil || !got.Answered {
		t.Fatal("lost original or answered flag", err)
	}
}

func TestAccountRevocationRollback(t *testing.T) {
	s, a := newOpsStore(t)
	ctx := t.Context()
	if err := s.CreateSession(ctx, "token", a.ID, time.Hour, "ip", "ua"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateAppPassword(ctx, a.ID, "client", "hash"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec("CREATE TRIGGER stop_delete BEFORE DELETE ON app_passwords BEGIN SELECT RAISE(ABORT,'test'); END"); err != nil {
		t.Fatal(err)
	}
	hash := "new"
	if err := s.UpdateAccount(ctx, a.ID, AccountPatch{PasswordHash: &hash, RevokeSessions: true, RevokeAppPasswords: true}); err == nil {
		t.Fatal("expected rollback")
	}
	got, err := s.GetAccount(ctx, a.ID)
	if err != nil || got.PasswordHash != a.PasswordHash {
		t.Fatal("partial password update", err)
	}
	if _, err := s.SessionAccount(ctx, "token"); err != nil {
		t.Fatal("partial session update", err)
	}
}
