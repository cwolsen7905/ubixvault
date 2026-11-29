package api

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/cwolsen7905/ubixvault/internal/approle"
	"github.com/cwolsen7905/ubixvault/internal/certauth"
	"github.com/cwolsen7905/ubixvault/internal/database"
	"github.com/cwolsen7905/ubixvault/internal/jwtauth"
	"github.com/cwolsen7905/ubixvault/internal/kubeauth"
	"github.com/cwolsen7905/ubixvault/internal/kv"
	"github.com/cwolsen7905/ubixvault/internal/ldapauth"
	"github.com/cwolsen7905/ubixvault/internal/pki"
	"github.com/cwolsen7905/ubixvault/internal/policy"
	"github.com/cwolsen7905/ubixvault/internal/quota"
	"github.com/cwolsen7905/ubixvault/internal/transit"
	"github.com/cwolsen7905/ubixvault/internal/userpass"
)

// Create or update, as in Vault (ADR D-025). A write to a path that names a
// stored entry needs the create capability when the entry does not exist yet
// and update when it does, so a policy that grants only create cannot replace
// an existing entry (for example reset a userpass password), and one that
// grants only update cannot add new ones. A write to any other path (an action
// such as transit/encrypt or pki/issue, or a singleton such as
// sys/quotas/config) has no existence check and needs update, as Vault treats
// it.
//
// existsFunc reports whether the entry a write request names already exists.
// Invalid names count as absent: the handler refuses them anyway.
type existsFunc func(h *Handler, r *http.Request) (bool, error)

// writeExistence maps a write route (its path pattern, without the method) to
// the check that decides create or update. Routes not listed need update.
var writeExistence = map[string]existsFunc{
	"/v1/secret/data/{path...}": func(h *Handler, r *http.Request) (bool, error) {
		_, err := h.kv.ReadMetadata(r.Context(), r.PathValue("path"))
		return found(err, kv.ErrSecretNotFound, kv.ErrInvalidPath)
	},
	"/v1/sys/policies/acl/{name}": func(h *Handler, r *http.Request) (bool, error) {
		_, err := h.policies.Get(r.Context(), r.PathValue("name"))
		return found(err, policy.ErrPolicyNotFound, policy.ErrInvalidName)
	},
	"/v1/sys/quotas/rate-limit/{name}": func(h *Handler, r *http.Request) (bool, error) {
		if err := h.quotas.EnsureLoaded(r.Context()); err != nil {
			return false, err
		}
		_, err := h.quotas.Get(r.PathValue("name"))
		return found(err, quota.ErrNotFound)
	},
	"/v1/sys/quotas/lease-count/{name}": func(h *Handler, r *http.Request) (bool, error) {
		if err := h.quotas.EnsureLoaded(r.Context()); err != nil {
			return false, err
		}
		_, err := h.quotas.GetLeaseCount(r.PathValue("name"))
		return found(err, quota.ErrNotFound)
	},
	"/v1/transit/keys/{name}": func(h *Handler, r *http.Request) (bool, error) {
		_, err := h.transit.ReadKey(r.Context(), r.PathValue("name"))
		return found(err, transit.ErrKeyNotFound, transit.ErrInvalidName)
	},
	"/v1/database/config": func(h *Handler, r *http.Request) (bool, error) {
		return h.database.Configured(r.Context())
	},
	"/v1/database/roles/{name}": func(h *Handler, r *http.Request) (bool, error) {
		_, err := h.database.ReadRole(r.Context(), r.PathValue("name"))
		return found(err, database.ErrRoleNotFound, database.ErrInvalidName)
	},
	"/v1/pki/roles/{name}": func(h *Handler, r *http.Request) (bool, error) {
		_, err := h.pki.ReadRole(r.Context(), r.PathValue("name"))
		return found(err, pki.ErrRoleNotFound, pki.ErrInvalidName)
	},
	"/v1/auth/kubernetes/config": func(h *Handler, r *http.Request) (bool, error) {
		return h.kubernetes.Configured(r.Context())
	},
	"/v1/auth/kubernetes/role/{name}": func(h *Handler, r *http.Request) (bool, error) {
		_, err := h.kubernetes.ReadRole(r.Context(), r.PathValue("name"))
		return found(err, kubeauth.ErrRoleNotFound, kubeauth.ErrInvalidName)
	},
	"/v1/auth/approle/role/{name}": func(h *Handler, r *http.Request) (bool, error) {
		_, err := h.approle.ReadRole(r.Context(), r.PathValue("name"))
		return found(err, approle.ErrRoleNotFound, approle.ErrInvalidName)
	},
	"/v1/auth/userpass/users/{username}": func(h *Handler, r *http.Request) (bool, error) {
		_, err := h.userpass.ReadUser(r.Context(), r.PathValue("username"))
		return found(err, userpass.ErrUserNotFound, userpass.ErrInvalidName)
	},
	"/v1/auth/jwt/config": func(h *Handler, r *http.Request) (bool, error) {
		return h.jwtauth.Configured(r.Context())
	},
	"/v1/auth/jwt/role/{name}": func(h *Handler, r *http.Request) (bool, error) {
		_, err := h.jwtauth.ReadRole(r.Context(), r.PathValue("name"))
		return found(err, jwtauth.ErrRoleNotFound, jwtauth.ErrInvalidName)
	},
	"/v1/auth/cert/certs/{name}": func(h *Handler, r *http.Request) (bool, error) {
		_, err := h.certauth.ReadCert(r.Context(), r.PathValue("name"))
		return found(err, certauth.ErrCertNotFound, certauth.ErrInvalidName)
	},
	"/v1/auth/ldap/config": func(h *Handler, r *http.Request) (bool, error) {
		_, err := h.ldap.ReadConfig(r.Context())
		return found(err, ldapauth.ErrNotConfigured)
	},
	"/v1/auth/ldap/groups/{name}": func(h *Handler, r *http.Request) (bool, error) {
		_, err := h.ldap.ReadGroup(r.Context(), r.PathValue("name"))
		return found(err, ldapauth.ErrGroupNotFound, ldapauth.ErrInvalidName)
	},
}

// found turns a read's error into an existence answer: nil means the entry
// exists, any of absent means it does not, anything else is an error.
func found(err error, absent ...error) (bool, error) {
	if err == nil {
		return true, nil
	}
	for _, a := range absent {
		if errors.Is(err, a) {
			return false, nil
		}
	}
	return false, err
}

// writeCapability is the capability a POST or PUT needs: create when its route
// has an existence check and the entry is absent, update otherwise.
func (h *Handler) writeCapability(ctx context.Context, r *http.Request) (policy.Capability, error) {
	check, ok := writeExistence[routePath(r.Pattern)]
	if !ok {
		return policy.Update, nil
	}
	exists, err := check(h, r.WithContext(ctx))
	if err != nil {
		return "", err
	}
	if exists {
		return policy.Update, nil
	}
	return policy.Create, nil
}

// routePath strips the method from a ServeMux pattern ("POST /v1/x" -> "/v1/x").
func routePath(pattern string) string {
	if i := strings.IndexByte(pattern, ' '); i >= 0 {
		return pattern[i+1:]
	}
	return pattern
}
