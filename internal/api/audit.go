package api

import (
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"net/http"
	"strings"

	"github.com/cwolsen7905/ubixvault/internal/audit"
	"github.com/cwolsen7905/ubixvault/internal/storage"
	"github.com/cwolsen7905/ubixvault/internal/token"
)

// auditHMACKeyPath is where the audit token-HMAC key lives in the barrier. One
// key per vault, not per process, so a token HMACs the same on every replica and
// across restarts.
const auditHMACKeyPath = "sys/audit/hmac-key"

// ServeHTTP dispatches to the configured routes. When audit logging is enabled it
// records a request entry before handling and a response entry after. Request
// auditing is fail-closed: if the entry cannot be recorded, the request is
// refused (500) and never processed, so nothing proceeds unaudited.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Vault accepts a list as either the LIST method or GET with list=true, and
	// its own client sends the latter. Normalize first, so routing, the ACL
	// check (list capability), rate limits, audit and HA forwarding all see LIST.
	if r.Method == http.MethodGet && r.URL.Query().Get("list") == "true" {
		r.Method = "LIST"
	}

	// Wrap once so both metrics and audit see the final status code; count every
	// request toward metrics regardless of the decisions below.
	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
	defer func() { h.metrics.ObserveRequest(rec.status) }()

	// An HA standby answers only lifecycle and health endpoints itself; anything
	// else belongs to the active replica, which audits and rate-limits it there.
	if h.core.Standby() && !standbyEndpoint(r.URL.Path) {
		if h.forward != nil {
			h.forward.ServeHTTP(rec, r)
			return
		}
		writeError(rec, http.StatusServiceUnavailable, "this replica is a standby; send requests to the active replica")
		return
	}

	// Rate limiting: throttle authenticated/lifecycle endpoints (health, metrics,
	// and the console are exempt so probes/scrapers/browsers aren't blocked).
	// Rate-limit quotas: the default (global) quota applies to every non-public
	// path — even while sealed, so init/unseal can't be brute-forced — while
	// named, path-scoped quotas live in the barrier and take effect once the
	// vault is unsealed (EnsureLoaded is a cheap no-op after its first success).
	if !publicEndpoint(r.URL.Path) {
		if !h.core.Barrier().Sealed() {
			_ = h.quotas.EnsureLoaded(r.Context())
		}
		if ok, name := h.quotas.Allow(apiPath(r), h.clientKey(r)); !ok {
			rec.Header().Set("Retry-After", "1")
			if name == "" {
				writeError(rec, http.StatusTooManyRequests, "rate limit exceeded")
			} else {
				writeError(rec, http.StatusTooManyRequests, "rate-limit quota exceeded: "+name)
			}
			return
		}
	}

	// Public endpoints (health, metrics, console) are not audited.
	if h.audit == nil || publicEndpoint(r.URL.Path) {
		h.dispatch(rec, r)
		return
	}

	base := audit.Entry{
		Operation:   operationForMethod(r.Method),
		Path:        apiPath(r),
		ClientToken: r.Header.Get(tokenHeader),
		RemoteAddr:  r.RemoteAddr,
		RequestID:   newRequestID(),
	}

	// Once unsealed, entries must carry the vault's token HMAC; if it cannot be
	// loaded the request is refused, like any other audit failure.
	if !h.core.Barrier().Sealed() {
		if err := h.ensureAuditKey(r.Context()); err != nil {
			writeError(rec, http.StatusInternalServerError, "audit logging failed")
			return
		}
	}

	// Look the token up now, so that the request entry can say who is asking;
	// authenticate uses the same answer. A bad token is not an error here: the
	// request is logged without an identity and then refused.
	state := &auditState{}
	if base.ClientToken != "" && !h.core.Barrier().Sealed() {
		state.looked = true
		state.tok, state.tokErr = h.tokens.Lookup(r.Context(), base.ClientToken)
		if state.tokErr == nil {
			base.Auth = auditIdentity(state.tok)
		}
	}
	r = r.WithContext(context.WithValue(r.Context(), auditCtxKey, state))

	req := base
	if err := h.audit.LogRequest(r.Context(), &req); err != nil {
		writeError(rec, http.StatusInternalServerError, "audit logging failed")
		return
	}

	// Deferred, so that a handler that panics still gets its outcome recorded. The
	// request has already been served; a response-audit failure cannot unwind it,
	// so it is best-effort (the fail-closed guarantee is on the request).
	defer func() {
		resp := base
		resp.StatusCode = rec.status
		resp.Issued = state.issued
		_ = h.audit.LogResponse(r.Context(), &resp)
	}()
	h.dispatch(rec, r)
}

// dispatch routes the request. A handler that panics (a snapshot aborting its
// connection, or a bug) counts as a 500 in audit and metrics, whatever status it
// had sent; the panic goes on to the HTTP server, which drops the connection.
func (h *Handler) dispatch(rec *statusRecorder, r *http.Request) {
	done := false
	defer func() {
		if !done {
			rec.status = http.StatusInternalServerError
		}
	}()
	h.mux.ServeHTTP(rec, r)
	done = true
}

// auditState carries what the audit entries need between ServeHTTP and the
// handlers, for one request.
type auditState struct {
	looked bool // tok and tokErr hold the lookup of the caller's token
	tok    *token.Token
	tokErr error
	issued *audit.Identity // the token this request created, if any
}

// auditFrom returns the request's audit state, or nil when auditing is off.
func auditFrom(ctx context.Context) *auditState {
	a, _ := ctx.Value(auditCtxKey).(*auditState)
	return a
}

// auditIdentity is what the audit log says about a token: nothing that can be used
// as a credential.
func auditIdentity(tok *token.Token) *audit.Identity {
	return &audit.Identity{
		Accessor:    tok.Accessor(),
		DisplayName: tok.DisplayName,
		EntityID:    tok.EntityID,
		Policies:    tok.Policies,
	}
}

// newRequestID returns a random ID (a version 4 UUID) for a request.
func newRequestID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // never fails (crypto/rand)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// ensureAuditKey installs the barrier's audit HMAC key in the audit broker,
// creating the key on first use. It is a no-op once installed, until a seal
// clears it (resetBarrierCaches).
func (h *Handler) ensureAuditKey(ctx context.Context) error {
	h.auditKeyMu.Lock()
	defer h.auditKeyMu.Unlock()
	if h.auditKeySet {
		return nil
	}
	b := h.core.Barrier()
	entry, err := b.Get(ctx, auditHMACKeyPath)
	if err != nil {
		return fmt.Errorf("audit: read hmac key: %w", err)
	}
	var key []byte
	if entry != nil {
		key = entry.Value
	} else {
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return fmt.Errorf("audit: generate hmac key: %w", err)
		}
		if err := b.Put(ctx, &storage.Entry{Key: auditHMACKeyPath, Value: key}); err != nil {
			return fmt.Errorf("audit: persist hmac key: %w", err)
		}
	}
	h.audit.SetHMACKey(key)
	h.auditKeySet = true
	return nil
}

// resetBarrierCaches drops state cached from the barrier: loaded quotas, the
// database plugin's connection, the Kubernetes TokenReview client, cached JWKS,
// and the audit HMAC key. Registered with core.OnSeal; the HA step-down path
// will call it too (docs/design/ha-active-standby.md). Each is reloaded lazily
// on first use after the next unseal.
func (h *Handler) resetBarrierCaches() {
	h.quotas.Reset()
	h.database.Reset()
	h.kubernetes.Reset()
	h.jwtauth.Reset()
	if h.audit != nil {
		h.auditKeyMu.Lock()
		h.audit.SetHMACKey(nil)
		h.auditKeySet = false
		h.auditKeyMu.Unlock()
	}
}

// publicEndpoint reports whether a path is an unauthenticated, non-sensitive
// endpoint — the health/metrics endpoints and the static console assets. These
// are exempt from both auditing and rate limiting. (The /v1/* calls the console
// makes on the operator's behalf are audited and rate-limited normally.)
func publicEndpoint(path string) bool {
	if strings.HasPrefix(path, "/ui/") {
		return true
	}
	switch path {
	case "/", "/ui", "/v1/sys/health", "/v1/sys/livez", "/v1/sys/metrics":
		return true
	default:
		return false
	}
}

// standbyEndpoint reports whether a standby replica serves path itself: the
// public endpoints, and the lifecycle calls that are per replica (unsealing and
// sealing this process, reading its seal status) or that take the HA lock
// themselves (init).
func standbyEndpoint(path string) bool {
	if publicEndpoint(path) {
		return true
	}
	switch path {
	case "/v1/sys/seal-status", "/v1/sys/unseal", "/v1/sys/seal", "/v1/sys/init", "/v1/sys/leader",
		// operator raft join runs on the joining node, which is sealed and a
		// standby (not a member yet) and cannot forward.
		"/v1/sys/storage/raft/join":
		return true
	default:
		return false
	}
}

// clientKey identifies the caller for rate limiting: the direct peer's IP, or, when
// trustForwarded is set, the last X-Forwarded-For address. The last one is what the
// proxy in front of the vault added; everything before it is whatever the caller
// sent, so using that would let a caller pick a new identity for each request.
func (h *Handler) clientKey(r *http.Request) string {
	if h.trustForwarded {
		// A proxy may add its own header line instead of extending the caller's.
		xff := strings.Join(r.Header.Values("X-Forwarded-For"), ",")
		if last := strings.TrimSpace(xff[strings.LastIndexByte(xff, ',')+1:]); last != "" {
			return last
		}
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

// operationForMethod maps an HTTP method to an audit operation name.
func operationForMethod(method string) string {
	switch method {
	case http.MethodGet:
		return "read"
	case "LIST":
		return "list"
	case http.MethodDelete:
		return "delete"
	case http.MethodPost, http.MethodPut:
		return "update"
	default:
		return strings.ToLower(method)
	}
}

// statusRecorder captures the response status code for auditing.
type statusRecorder struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (r *statusRecorder) WriteHeader(code int) {
	if !r.wrote {
		r.status = code
		r.wrote = true
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	r.wrote = true
	return r.ResponseWriter.Write(b)
}
