package middleware

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/google/uuid"
	_ "github.com/lib/pq"

	"github.com/antiddos/scrubbing-gateway/internal/control/auth"
)

func getTestDB(t *testing.T) *sql.DB {
	connStr := os.Getenv("DATABASE_URL")
	if connStr == "" {
		connStr = "postgres://postgres:postgres@localhost:5432/antiddos?sslmode=disable"
	}
	db, err := sql.Open("postgres", connStr)
	if err != nil {
		t.Fatalf("Database connection failed: %v", err)
	}
	db.SetMaxOpenConns(1)
	return db
}

func TestRequireRole(t *testing.T) {
	tests := []struct {
		name           string
		claims         *auth.Claims
		allowedRoles   []string
		expectedStatus int
	}{
		{
			name:           "No claims in context",
			claims:         nil,
			allowedRoles:   []string{"admin"},
			expectedStatus: http.StatusForbidden,
		},
		{
			name: "Role does not match",
			claims: &auth.Claims{
				UserID: uuid.New(),
				Role:   "user",
			},
			allowedRoles:   []string{"admin"},
			expectedStatus: http.StatusForbidden,
		},
		{
			name: "Role matches single",
			claims: &auth.Claims{
				UserID: uuid.New(),
				Role:   "admin",
			},
			allowedRoles:   []string{"admin"},
			expectedStatus: http.StatusOK,
		},
		{
			name: "Role matches multi",
			claims: &auth.Claims{
				UserID: uuid.New(),
				Role:   "user",
			},
			allowedRoles:   []string{"admin", "user"},
			expectedStatus: http.StatusOK,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
			})

			req := httptest.NewRequest("GET", "/", nil)
			if tt.claims != nil {
				ctx := context.WithValue(req.Context(), ClaimsKey, tt.claims)
				req = req.WithContext(ctx)
			}
			rr := httptest.NewRecorder()

			middleware := RequireRole(tt.allowedRoles...)
			middleware(handler).ServeHTTP(rr, req)

			if rr.Code != tt.expectedStatus {
				t.Errorf("Expected status %d, got %d", tt.expectedStatus, rr.Code)
			}
		})
	}
}

func TestImpersonationGuard(t *testing.T) {
	tests := []struct {
		name           string
		claims         *auth.Claims
		method         string
		expectedStatus int
	}{
		{
			name: "No impersonation, POST permitted",
			claims: &auth.Claims{
				UserID:          uuid.New(),
				Role:            "admin",
				IsImpersonation: false,
			},
			method:         "POST",
			expectedStatus: http.StatusOK,
		},
		{
			name: "Impersonation active, GET permitted",
			claims: &auth.Claims{
				UserID:          uuid.New(),
				Role:            "user",
				IsImpersonation: true,
			},
			method:         "GET",
			expectedStatus: http.StatusOK,
		},
		{
			name: "Impersonation active, POST forbidden",
			claims: &auth.Claims{
				UserID:          uuid.New(),
				Role:            "user",
				IsImpersonation: true,
			},
			method:         "POST",
			expectedStatus: http.StatusForbidden,
		},
		{
			name: "Impersonation active, DELETE forbidden",
			claims: &auth.Claims{
				UserID:          uuid.New(),
				Role:            "user",
				IsImpersonation: true,
			},
			method:         "DELETE",
			expectedStatus: http.StatusForbidden,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
			})

			req := httptest.NewRequest(tt.method, "/", nil)
			ctx := context.WithValue(req.Context(), ClaimsKey, tt.claims)
			req = req.WithContext(ctx)
			rr := httptest.NewRecorder()

			middleware := ImpersonationGuard()
			middleware(handler).ServeHTTP(rr, req)

			if rr.Code != tt.expectedStatus {
				t.Errorf("Expected status %d, got %d", tt.expectedStatus, rr.Code)
			}
		})
	}
}

func TestSetDBSession(t *testing.T) {
	db := getTestDB(t)
	defer db.Close()

	t.Run("DB session context propagation", func(t *testing.T) {
		uID := uuid.New()
		claims := &auth.Claims{
			UserID: uID,
			Role:   "user",
		}

		ctx := context.WithValue(context.Background(), ClaimsKey, claims)
		req := httptest.NewRequest("GET", "/?reason=audit-reason-test", nil).WithContext(ctx)
		rr := httptest.NewRecorder()

		innerHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, ok := GetConn(r)
			if !ok {
				t.Fatalf("Connection not found in request context")
			}

			var actorID, reason string
			err := conn.QueryRowContext(r.Context(), "SELECT current_setting('app.current_actor_id', true), current_setting('app.current_reason', true)").Scan(&actorID, &reason)
			if err != nil {
				t.Fatalf("Query failed: %v", err)
			}
			if actorID != uID.String() {
				t.Errorf("Expected actor ID %s, got %s", uID.String(), actorID)
			}
			if reason != "audit-reason-test" {
				t.Errorf("Expected reason 'audit-reason-test', got '%s'", reason)
			}
			w.WriteHeader(http.StatusOK)
		})

		middleware := SetDBSession(db)
		middleware(innerHandler).ServeHTTP(rr, req)

		if rr.Code != http.StatusOK {
			t.Errorf("Expected status 200, got %d", rr.Code)
		}
	})
}
