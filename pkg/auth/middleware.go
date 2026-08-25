package auth

import (
	"errors"
	"net/http"
	"strings"
)

// TokenFromRequest extracts the raw token from "Authorization: Bearer
// <token>" or the X-Azar-Token header.
func TokenFromRequest(r *http.Request) string {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
	}
	return r.Header.Get("X-Azar-Token")
}

// Require wraps a handler with token+verb authorization. Pool-scoped
// checks stay with the handler (it knows the pool from the URL) via
// Policy.Authorize — the middleware covers the pool-independent layer.
func (p *Policy) Require(verb Verb) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, err := p.Authorize(TokenFromRequest(r), verb, ""); err != nil {
				http.Error(w, err.Error(), StatusFor(err))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// StatusFor maps authorization errors to HTTP status codes.
func StatusFor(err error) int {
	switch {
	case errors.Is(err, ErrNoToken), errors.Is(err, ErrUnknownToken):
		return http.StatusUnauthorized
	case errors.Is(err, ErrForbidden), errors.Is(err, ErrPoolDenied):
		return http.StatusForbidden
	default:
		return http.StatusInternalServerError
	}
}
