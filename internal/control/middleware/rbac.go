package middleware

import (
	"context"
	"database/sql"
	"net/http"

	"github.com/antiddos/scrubbing-gateway/internal/control/auth"
)

type contextKey string

const (
	ClaimsKey contextKey = "claims"
	ConnKey   contextKey = "db_conn"
)

// GetContextWithClaims creates a new context with auth claims
func GetContextWithClaims(ctx context.Context, claims *auth.Claims) context.Context {
	return context.WithValue(ctx, ClaimsKey, claims)
}

func GetClaims(r *http.Request) (*auth.Claims, bool) {
	claims, ok := r.Context().Value(ClaimsKey).(*auth.Claims)
	return claims, ok
}

// GetConn retrieves the checked-out request connection if available
func GetConn(r *http.Request) (*sql.Conn, bool) {
	conn, ok := r.Context().Value(ConnKey).(*sql.Conn)
	return conn, ok
}

func RequireRole(allowedRoles ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := GetClaims(r)
			if !ok {
				http.Error(w, "Forbidden: authentication claims missing", http.StatusForbidden)
				return
			}

			roleAllowed := false
			for _, role := range allowedRoles {
				if claims.Role == role {
					roleAllowed = true
					break
				}
			}

			if !roleAllowed {
				http.Error(w, "Forbidden: insufficient permissions", http.StatusForbidden)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

func SetDBSession(db *sql.DB) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := GetClaims(r)
			if ok && db != nil {
				actorID := claims.UserID
				if claims.IsImpersonation && claims.ViewOwnerUserID != nil {
					actorID = *claims.ViewOwnerUserID
				}

				reason := r.URL.Query().Get("reason")
				if reason == "" {
					reason = r.Header.Get("X-Audit-Reason")
				}
				if reason == "" {
					reason = "No reason provided"
				}

				// Check out a connection for the duration of this request
				conn, err := db.Conn(r.Context())
				if err == nil {
					defer conn.Close()

					// Set session parameters (session-wide, false) using $1 for each separate query
					_, _ = conn.ExecContext(r.Context(), "SELECT set_config('app.current_actor_id', $1, false)", actorID.String())
					_, _ = conn.ExecContext(r.Context(), "SELECT set_config('app.current_reason', $1, false)", reason)

					defer func() {
						// Clean up to prevent connection pollution in pool
						_, _ = conn.ExecContext(r.Context(), "SELECT set_config('app.current_actor_id', '', false)")
						_, _ = conn.ExecContext(r.Context(), "SELECT set_config('app.current_reason', '', false)")
					}()

					// Put the connection in the request context
					r = r.WithContext(context.WithValue(r.Context(), ConnKey, conn))
					next.ServeHTTP(w, r)
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}
