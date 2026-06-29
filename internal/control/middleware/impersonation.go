package middleware

import (
	"net/http"
)

func ImpersonationGuard() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := GetClaims(r)
			if ok && claims.IsImpersonation {
				method := r.Method
				if method == "POST" || method == "PUT" || method == "PATCH" || method == "DELETE" {
					http.Error(w, "Forbidden: write operations not allowed during impersonation", http.StatusForbidden)
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}
