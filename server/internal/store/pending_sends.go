package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

type PendingSend struct {
	ID         int64     `json:"id"`
	AccountID  int64     `json:"-"`
	From       string    `json:"-"`
	Rcpts      []string  `json:"-"`
	Raw        []byte    `json:"-"`
	DraftID    int64     `json:"-"`
	OriginalID int64     `json:"-"`
	CreatedAt  time.Time `json:"createdAt"`
	SendAt     time.Time `json:"sendAt"`
	State      string    `json:"state"`
}

// Bind the message to its owner, envelope and immutable cleanup references.
func (p *PendingSend) aad(rcpts string) []byte {
	return []byte(fmt.Sprintf("postwerk/pending/v1/%d/%d/%d/%d/%q/%s", p.AccountID, p.ID, p.DraftID, p.OriginalID, p.From, rcpts))
}

// Seal pending messages from installations predating encrypted Undo Send.
// Process one message at a time to bound memory, including large attachments.
func (s *Store) sealLegacyPending(ctx context.Context) error {
	for {
		err := s.tx(ctx, func(tx *sql.Tx) error {
			var p PendingSend
			var rcpts string
			err := tx.QueryRowContext(ctx, "SELECT id,account_id,from_addr,rcpts,raw FROM pending_sends WHERE sealed=0 LIMIT 1").Scan(&p.ID, &p.AccountID, &p.From, &rcpts, &p.Raw)
			if err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx, "UPDATE pending_sends SET raw=?, sealed=1 WHERE id=?", s.Vault.Seal(p.Raw, p.aad(rcpts)), p.ID)
			return err
		})
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func (s *Store) SavePendingSend(ctx context.Context, p *PendingSend) error {
	rcpts := js(p.Rcpts)
	return s.tx(ctx, func(tx *sql.Tx) error {
		id, err := nextID(ctx, tx, "pending_sends")
		if err != nil {
			return err
		}
		p.ID = id
		p.State = "waiting"
		p.CreatedAt = time.Now()
		_, err = tx.ExecContext(ctx, `INSERT INTO pending_sends(id,account_id,from_addr,rcpts,raw,created_at,send_at,sealed,draft_id,original_id)
   VALUES(?,?,?,?,?,?,?,1,?,?)`, id, p.AccountID, p.From, rcpts, s.Vault.Seal(p.Raw, p.aad(rcpts)), p.CreatedAt.Unix(), p.SendAt.UnixMilli(), p.DraftID, p.OriginalID)
		return err
	})
}

// PendingSends returns only metadata, never another account's mail or full attachments.
func (s *Store) PendingSends(ctx context.Context, owner int64) ([]PendingSend, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id,state,created_at,send_at FROM pending_sends WHERE account_id=? ORDER BY send_at,id`, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PendingSend{}
	for rows.Next() {
		var p PendingSend
		var created, send int64
		if err := rows.Scan(&p.ID, &p.State, &created, &send); err != nil {
			return nil, err
		}
		p.CreatedAt = ts(created)
		p.SendAt = time.UnixMilli(send)
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) PendingMessage(ctx context.Context, id, owner int64, state string) (*PendingSend, error) {
	var p PendingSend
	var rcpts string
	err := s.DB.QueryRowContext(ctx, `SELECT id,account_id,from_addr,rcpts,raw,draft_id,original_id FROM pending_sends
 WHERE id=? AND account_id=? AND state=? AND sealed=1`, id, owner, state).Scan(&p.ID, &p.AccountID, &p.From, &rcpts, &p.Raw, &p.DraftID, &p.OriginalID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	p.Raw, err = s.Vault.Open(p.Raw, p.aad(rcpts))
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal([]byte(rcpts), &p.Rcpts); err != nil {
		return nil, err
	}
	return &p, nil
}

// Claim and undo are mutually exclusive. Never replay a possibly partially
// submitted message after an interrupted worker.
func (s *Store) ClaimPending(ctx context.Context) (id, owner int64, err error) {
	err = s.DB.QueryRowContext(ctx, `UPDATE pending_sends SET state='sending' WHERE id=(
 SELECT id FROM pending_sends WHERE state='waiting' AND send_at<=? ORDER BY send_at,id LIMIT 1)
 RETURNING id,account_id`, time.Now().UnixMilli()).Scan(&id, &owner)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return
}

func (s *Store) RecoverPending(ctx context.Context) error {
	_, err := s.DB.ExecContext(ctx, "UPDATE pending_sends SET state='failed' WHERE state='sending'")
	return err
}

func (s *Store) FailPending(ctx context.Context, id int64) error {
	_, err := s.DB.ExecContext(ctx, "UPDATE pending_sends SET state='failed' WHERE id=? AND state='sending'", id)
	return err
}

func (s *Store) DeletePendingSend(ctx context.Context, owner, id int64, state string) error {
	res, err := s.DB.ExecContext(ctx, "DELETE FROM pending_sends WHERE id=? AND account_id=? AND state=?", id, owner, state)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// FinishSubmission runs only after a successful handoff. Cleanup failures
// must never prompt a second submission.
func (s *Store) FinishSubmission(ctx context.Context, owner, original, draft int64) error {
	var replyErr, draftErr error
	if original != 0 {
		yes := true
		replyErr = s.UpdateMessage(ctx, owner, original, MessagePatch{Answered: &yes})
	}
	if draft != 0 {
		mb, err := s.MailboxByRole(ctx, owner, "drafts")
		if err != nil {
			return errors.Join(replyErr, err)
		}
		d, err := s.GetMessage(ctx, owner, draft)
		if err == nil && d.MailboxID == mb {
			draftErr = s.DeleteMessage(ctx, owner, draft)
		} else if !errors.Is(err, ErrNotFound) {
			draftErr = err
		}
	}
	return errors.Join(replyErr, draftErr)
}
