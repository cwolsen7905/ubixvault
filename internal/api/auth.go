package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/cwolsen7905/ubixvault/internal/barrier"
	"github.com/cwolsen7905/ubixvault/internal/policy"
	"github.com/cwolsen7905/ubixvault/internal/token"
)

// tokenHeader is the request header carrying the client token.
const tokenHeader = "X-Vault-Token" //nolint:gosec // G101: this is an HTTP header name, not a credential

// selfTokenPaths are the endpoints every authenticated token may call about
// itself without an ACL grant (see authorize), as under Vault's default policy.
var selfTokenPaths = map[string]bool{
	"sys/capabilities-self":  true,
	"auth/token/lookup-self": true,
	"auth/token/renew-self":  true,
	"auth/token/revoke-self": true,
}

// ctxKey is an unexported context key type.
type ctxKey int

const (
	tokenCtxKey ctxKey = iota
	auditCtxKey
)

// authenticate wraps a handler so it runs only for a request that is both
// authenticated (a valid X-Vault-Token) and authorized (the token's policies
// permit the operation on the path). The authenticated token is placed on the
// request context.
func (h *Handler) authenticate(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get(tokenHeader)
		if id == "" {
			writeError(w, http.StatusUnauthorized, "missing authentication token")
			return
		}

		tok, err := h.lookupToken(r, id)
		switch {
		case errors.Is(err, barrier.ErrSealed):
			writeError(w, http.StatusServiceUnavailable, "vault is sealed")
			return
		case errors.Is(err, token.ErrTokenNotFound), errors.Is(err, token.ErrTokenExpired):
			writeError(w, http.StatusForbidden, "permission denied")
			return
		case err != nil:
			writeInternal(w, err)
			return
		}

		allowed, err := h.authorize(r, tok)
		if err != nil {
			writeInternal(w, err)
			return
		}
		if !allowed {
			writeError(w, http.StatusForbidden, "permission denied")
			return
		}

		ctx := context.WithValue(r.Context(), tokenCtxKey, tok)
		next(w, r.WithContext(ctx))
	}
}

// lookupToken returns the caller's token, from the audit step when that has already
// looked it up for this request.
func (h *Handler) lookupToken(r *http.Request, id string) (*token.Token, error) {
	if a := auditFrom(r.Context()); a != nil && a.looked {
		return a.tok, a.tokErr
	}
	return h.tokens.Lookup(r.Context(), id)
}

// tokenFromContext returns the authenticated token placed on the context by
// authenticate.
func tokenFromContext(ctx context.Context) (*token.Token, bool) {
	tok, ok := ctx.Value(tokenCtxKey).(*token.Token)
	return tok, ok
}

// apiPath is the policy-space path for a request: the URL path without the
// "/v1/" version prefix (e.g. "secret/data/app").
func apiPath(r *http.Request) string {
	return strings.TrimPrefix(r.URL.Path, "/v1/")
}

// authorize reports whether tok may make request r. Root tokens are always
// permitted; others are evaluated against the ACL formed by their policies.
// HTTP methods map to capabilities: GET→read, LIST→list, DELETE→delete,
// POST/PUT→create or update. A write must also satisfy the
// allowed_parameters / denied_parameters of the rule that governs it.
func (h *Handler) authorize(r *http.Request, tok *token.Token) (bool, error) {
	ctx, method, path := r.Context(), r.Method, apiPath(r)
	if tok.IsRoot() {
		return true, nil
	}

	// Every token may access its own cubbyhole. Access is scoped to the token by
	// construction (the storage path derives from the token), so no ACL grant is
	// needed or would widen it — this mirrors Vault's built-in default policy.
	if path == cubbyholeMountPrefix || strings.HasPrefix(path, cubbyholeMountPrefix+"/") {
		return true, nil
	}

	// Likewise every token may look itself up, renew itself and revoke itself —
	// as under Vault's built-in default policy. Each acts only on the calling
	// token, and renewal can never pass the token's ceiling (token.Store.MaxExpiry),
	// so none of them extends what the token may do or for how long.
	if selfTokenPaths[path] {
		return true, nil
	}

	acl, err := h.aclFor(ctx, tok)
	if err != nil {
		return false, err
	}

	switch method {
	case http.MethodGet:
		return acl.Allows(path, policy.Read), nil
	case "LIST":
		return acl.Allows(path, policy.List), nil
	case http.MethodDelete:
		return acl.Allows(path, policy.Delete), nil
	case http.MethodPost, http.MethodPut:
		// Neither capability: refuse before touching storage, so an unauthorised
		// write costs no read and cannot turn a storage error into a 500.
		if !acl.Allows(path, policy.Create) && !acl.Allows(path, policy.Update) {
			return false, nil
		}
		// create for a new entry, update for an existing one or for an action
		// (existence.go, ADR D-025); parameter limits come from that capability.
		need, err := h.writeCapability(ctx, r)
		if err != nil {
			return false, err
		}
		if !acl.Allows(path, need) {
			return false, nil
		}
		return requestParametersAllowed(r, acl.Parameters(path, need)), nil
	default:
		return false, nil
	}
}

// requestParametersAllowed checks a write's JSON body against params. The
// body is read only when there are limits, and is put back for the handler.
// A body that cannot be checked — too large, not a JSON object — is refused:
// limits that cannot be applied must not be skipped.
func requestParametersAllowed(r *http.Request, params *policy.Parameters) bool {
	if params == nil {
		return true
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil || len(body) > maxBodyBytes {
		return false
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	if len(bytes.TrimSpace(body)) == 0 {
		return params.Allows(nil)
	}
	var data map[string]any
	if err := json.Unmarshal(body, &data); err != nil || data == nil {
		return false
	}
	return params.Allows(data)
}

// hasSudo reports whether tok holds the sudo capability on path. Root tokens
// always do.
func (h *Handler) hasSudo(ctx context.Context, tok *token.Token, path string) (bool, error) {
	if tok.IsRoot() {
		return true, nil
	}
	acl, err := h.aclFor(ctx, tok)
	if err != nil {
		return false, err
	}
	return acl.Allows(path, policy.Sudo), nil
}

// aclFor builds the ACL for a non-root token: its own policies plus any its
// identity entity contributes, with {{identity.*}} placeholders resolved.
func (h *Handler) aclFor(ctx context.Context, tok *token.Token) (*policy.ACL, error) {
	// A token's effective policies are its own plus any contributed by the
	// identity entity it belongs to (identity only ever adds).
	names := tok.Policies
	var resolve func(string) (string, bool)
	if h.identity != nil && tok.EntityID != "" {
		entityPolicies, err := h.identity.PoliciesFor(ctx, tok.EntityID)
		if err != nil {
			return nil, err
		}
		if len(entityPolicies) > 0 {
			names = append(append([]string{}, tok.Policies...), entityPolicies...)
		}
		// Template values for {{identity.*}} placeholders in policy paths.
		vals, err := h.identity.TemplateValues(ctx, tok.EntityID)
		if err != nil {
			return nil, err
		}
		if len(vals) > 0 {
			resolve = func(key string) (string, bool) { v, ok := vals[key]; return v, ok }
		}
	}

	var policies []*policy.Policy
	for _, name := range names {
		p, err := h.policies.Get(ctx, name)
		switch {
		case errors.Is(err, policy.ErrPolicyNotFound):
			continue // a named-but-missing policy grants nothing
		case err != nil:
			return nil, err
		}
		if resolve != nil {
			p = p.Templated(resolve) // resolve {{identity.*}} placeholders
		}
		policies = append(policies, p)
	}
	return policy.NewACL(policies...), nil
}
