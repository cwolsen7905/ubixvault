package api

import (
	"net/http"
	"time"
)

// lockedUsers handles GET /v1/sys/locked-users: the accounts that are locked now.
func (h *Handler) lockedUsers(w http.ResponseWriter, _ *http.Request) {
	type user struct {
		Method string    `json:"method"`
		Name   string    `json:"name"`
		Until  time.Time `json:"locked_until"`
	}
	users := []user{}
	for _, a := range h.lockout.Locked() {
		users = append(users, user{a.Method, a.Name, a.Until.UTC()})
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"locked_users": users}})
}

// unlockUser handles POST /v1/sys/locked-users/{method}/unlock/{name}, with the name
// as lockedUsers reports it. Unlocking an account that is not locked succeeds.
func (h *Handler) unlockUser(w http.ResponseWriter, r *http.Request) {
	h.lockout.Unlock(r.PathValue("method"), r.PathValue("name"))
	w.WriteHeader(http.StatusNoContent)
}
