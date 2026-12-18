package main

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"postwerk/internal/store"
)

type pendingSubmitter interface {
	Submit(context.Context, *store.Account, string, []string, []byte, bool) (*store.Message, error)
}

func runPendingSends(ctx context.Context, st *store.Store, svc pendingSubmitter, log *slog.Logger) {
	log = log.With("component", "undosend")
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		if err := st.RecoverPending(ctx); err == nil {
			break
		} else {
			log.Error("recover interrupted sends", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
	for ctx.Err() == nil {
		id, owner, err := st.ClaimPending(ctx)
		if err == nil {
			submitPending(ctx, st, svc, log, id, owner)
			continue
		}
		if !errors.Is(err, store.ErrNotFound) {
			log.Error("claim pending send", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func submitPending(ctx context.Context, st *store.Store, svc pendingSubmitter, log *slog.Logger, id, owner int64) {
	log = log.With("pending", id, "account", owner)
	p, err := st.PendingMessage(ctx, id, owner, "sending")
	if err == nil {
		var a *store.Account
		a, err = st.GetAccount(ctx, owner)
		if err == nil && (a.Disabled || a.MustChangePassword || a.Email != p.From) {
			err = errors.New("sender no longer authorized")
		}
		if err == nil {
			_, err = svc.Submit(ctx, a, p.From, p.Rcpts, p.Raw, true)
		}
	}
	// Persist the outcome even if shutdown cancelled the delivery context.
	finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	if err != nil {
		log.Error("submission failed; retained for review", "err", err)
		if err := st.FailPending(finish, id); err != nil {
			log.Error("mark failed send", "err", err)
		}
		return
	}
	if err := st.DeletePendingSend(finish, owner, id, "sending"); err != nil {
		log.Error("remove submitted send", "err", err)
	}
	if err := st.FinishSubmission(finish, owner, p.OriginalID, p.DraftID); err != nil {
		log.Error("update draft or reply", "err", err)
	}
	log.Info("pending send submitted")
}
