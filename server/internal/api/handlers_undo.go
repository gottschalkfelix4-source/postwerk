package api

import (
	"net/http"

	"postwerk/internal/store"
)

// undoRoutes registers the webmail "Undo Send" endpoints.
func (s *Server) undoRoutes(m *http.ServeMux) {
	m.HandleFunc("POST /api/mail/send/pending/{id}/undo", s.user(s.undoPendingSend))
	m.HandleFunc("GET /api/mail/send/pending", s.user(s.listPendingSends))
	m.HandleFunc("GET /api/mail/send/pending/{id}/raw", s.user(s.downloadFailedSend))
	m.HandleFunc("DELETE /api/mail/send/pending/{id}", s.user(s.discardFailedSend))
}

// undoSeconds returns the configured undo window for webmail sends.
func (s *Server) undoSeconds() int {
	n := s.Settings.Get().Web.UndoSendSeconds
	if n < 0 {
		return 0
	}
	if n > 300 {
		return 300
	}
	return n
}

func (s *Server) downloadFailedSend(w http.ResponseWriter, r *http.Request, u *store.Account) (any, error) {
	id, err := pathID(r, "id")
	if err != nil {
		return nil, err
	}
	p, err := s.Store.PendingMessage(r.Context(), id, u.ID, "failed")
	if err == store.ErrNotFound {
		return nil, errNotFound
	}
	if err != nil {
		return nil, err
	}
	w.Header().Set("Content-Type", "message/rfc822")
	w.Header().Set("Content-Disposition", `attachment; filename="versand.eml"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Write(p.Raw)
	return nil, nil
}

func (s *Server) discardFailedSend(w http.ResponseWriter, r *http.Request, u *store.Account) (any, error) {
	id, err := pathID(r, "id")
	if err != nil {
		return nil, err
	}
	err = s.Store.DeletePendingSend(r.Context(), u.ID, id, "failed")
	if err == store.ErrNotFound {
		return nil, errNotFound
	}
	return ok(), err
}

func (s *Server) undoPendingSend(w http.ResponseWriter, r *http.Request, u *store.Account) (any, error) {
	id, err := pathID(r, "id")
	if err != nil {
		return nil, err
	}
	if err := s.Store.DeletePendingSend(r.Context(), u.ID, id, "waiting"); err != nil {
		if err == store.ErrNotFound {
			return nil, errNotFound
		}
		return nil, err
	}
	s.Log.Info("send undone", "component", "webmail", "user", u.Email, "pending", id)
	return ok(), nil
}

func (s *Server) listPendingSends(w http.ResponseWriter, r *http.Request, u *store.Account) (any, error) {
	out, err := s.Store.PendingSends(r.Context(), u.ID)
	if err != nil {
		return nil, err
	}
	return map[string]any{"items": out}, nil
}
