package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/antiddos/scrubbing-gateway/internal/control/auth"
	"github.com/antiddos/scrubbing-gateway/internal/control/crypto"
	"github.com/antiddos/scrubbing-gateway/internal/control/middleware"
	"github.com/antiddos/scrubbing-gateway/internal/control/policy"
)

type HandlerContext struct {
	DB        *sql.DB
	Auth      *auth.Auth
	Encryptor *crypto.Encryptor
	Compiler  *policy.Compiler
}

func (ctx *HandlerContext) getClaims(r *http.Request) (*auth.Claims, error) {
	claims, ok := middleware.GetClaims(r)
	if !ok {
		return nil, errors.New("Unauthorized: authentication credentials missing")
	}
	return claims, nil
}

func (ctx *HandlerContext) getAuditReason(r *http.Request) (string, error) {
	reason := r.URL.Query().Get("reason")
	if reason == "" {
		reason = r.Header.Get("X-Audit-Reason")
	}
	if reason == "" {
		return "", errors.New("Audit reason is required for mutating operations")
	}
	return reason, nil
}

func (ctx *HandlerContext) getDB(r *http.Request) (interface {
	ExecContext(ctx context.Context, query string, args ...interface{}) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...interface{}) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...interface{}) *sql.Row
}, error) {
	conn, ok := middleware.GetConn(r)
	if ok && conn != nil {
		return conn, nil
	}
	if ctx.DB != nil {
		return ctx.DB, nil
	}
	return nil, errors.New("Database connection unavailable")
}

func (ctx *HandlerContext) writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func (ctx *HandlerContext) writeError(w http.ResponseWriter, status int, errMsg string) {
	ctx.writeJSON(w, status, map[string]string{"error": errMsg})
}
