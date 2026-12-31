package api

import (
	"errors"
	"net/http"

	"github.com/cwolsen7905/ubixvault/internal/token"
)

// These endpoints act on a token other than the caller's, as Vault's of the same
// names do. The ACL grant on the path is the authority: whoever may update
// auth/token/revoke-accessor may revoke any token, root tokens included.

// tokenRequest names a token by value.
type tokenRequest struct {
	Token string `json:"token"`
}

// accessorRequest names a token by accessor (see token.Token.Accessor).
type accessorRequest struct {
	Accessor string `json:"accessor"`
}

// tokenLookup describes the token in the request body.
func (h *Handler) tokenLookup(w http.ResponseWriter, r *http.Request) {
	var req tokenRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Token == "" {
		writeError(w, http.StatusBadRequest, "missing token")
		return
	}
	tok, err := h.tokens.Lookup(r.Context(), req.Token)
	if err != nil {
		writeTokenError(w, err, "bad token")
		return
	}
	h.writeTokenInfo(w, r, tok, tok.ID)
}

// tokenLookupAccessor describes a token without revealing its value.
func (h *Handler) tokenLookupAccessor(w http.ResponseWriter, r *http.Request) {
	var req accessorRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Accessor == "" {
		writeError(w, http.StatusBadRequest, "missing accessor")
		return
	}
	tok, err := h.tokens.LookupAccessor(r.Context(), req.Accessor)
	if err != nil {
		writeTokenError(w, err, "invalid accessor")
		return
	}
	h.writeTokenInfo(w, r, tok, "")
}

// tokenRevoke revokes the token in the request body and everything under it. One
// already gone is a success, so a retry is safe.
func (h *Handler) tokenRevoke(w http.ResponseWriter, r *http.Request) {
	var req tokenRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Token == "" {
		writeError(w, http.StatusBadRequest, "missing token")
		return
	}
	if _, err := h.tokens.RevokeTree(r.Context(), req.Token, h.cleanupToken); err != nil {
		writeInternal(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// tokenRevokeAccessor revokes a token by accessor. An unknown accessor is an
// error: the operator must not take a typing mistake for a dead token.
func (h *Handler) tokenRevokeAccessor(w http.ResponseWriter, r *http.Request) {
	var req accessorRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Accessor == "" {
		writeError(w, http.StatusBadRequest, "missing accessor")
		return
	}
	if _, err := h.tokens.RevokeAccessor(r.Context(), req.Accessor, h.cleanupToken); err != nil {
		writeTokenError(w, err, "invalid accessor")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// tokenListAccessors lists every token's accessor. As in Vault it needs sudo on
// top of list: with revoke-accessor, the list is enough to revoke everything.
func (h *Handler) tokenListAccessors(w http.ResponseWriter, r *http.Request) {
	caller, ok := tokenFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusInternalServerError, "no token on request")
		return
	}
	sudo, err := h.hasSudo(r.Context(), caller, "auth/token/accessors")
	if err != nil {
		writeInternal(w, err)
		return
	}
	if !sudo {
		writeError(w, http.StatusForbidden, "permission denied")
		return
	}
	accessors, err := h.tokens.ListAccessors(r.Context())
	if err != nil {
		writeInternal(w, err)
		return
	}
	writeData(w, map[string]any{"keys": accessors})
}

// writeTokenError answers a failed lookup: 404 with msg when there is no such
// live token.
func writeTokenError(w http.ResponseWriter, err error, msg string) {
	if errors.Is(err, token.ErrTokenNotFound) || errors.Is(err, token.ErrTokenExpired) {
		writeError(w, http.StatusNotFound, msg)
		return
	}
	writeInternal(w, err)
}
