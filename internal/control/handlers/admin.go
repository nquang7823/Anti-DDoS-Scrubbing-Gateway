package handlers

import (
	"database/sql"
	"encoding/json"
	"net/http"

	"github.com/google/uuid"
)

type ImpersonateReq struct {
	TargetUserID string `json:"target_user_id"`
	Reason       string `json:"reason"`
}

func (ctx *HandlerContext) HandleImpersonate(w http.ResponseWriter, r *http.Request) {
	claims, err := ctx.getClaims(r)
	if err != nil {
		ctx.writeError(w, http.StatusUnauthorized, err.Error())
		return
	}

	if claims.Role != "admin" {
		ctx.writeError(w, http.StatusForbidden, "Forbidden: admin role required")
		return
	}

	if r.Method != http.MethodPost {
		ctx.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	var req ImpersonateReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		ctx.writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	targetUID, err := uuid.Parse(req.TargetUserID)
	if err != nil {
		ctx.writeError(w, http.StatusBadRequest, "Invalid target_user_id UUID format")
		return
	}

	if req.Reason == "" {
		ctx.writeError(w, http.StatusBadRequest, "Reason is required for impersonation")
		return
	}

	token, err := ctx.Auth.CreateImpersonationToken(claims.UserID, targetUID, req.Reason)
	if err != nil {
		ctx.writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	ctx.writeJSON(w, http.StatusOK, map[string]string{
		"token":   token,
		"message": "Impersonation token generated successfully",
	})
}

func (ctx *HandlerContext) HandleAlerts(w http.ResponseWriter, r *http.Request) {
	claims, err := ctx.getClaims(r)
	if err != nil {
		ctx.writeError(w, http.StatusUnauthorized, err.Error())
		return
	}

	db, err := ctx.getDB(r)
	if err != nil {
		ctx.writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if r.Method != http.MethodGet {
		ctx.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	var rows *sql.Rows
	if claims.Role == "admin" {
		rows, err = db.QueryContext(r.Context(), "SELECT id, severity, type, dedupe_key, COALESCE(affected_service_id::text, ''), owner_user_id, dispatch_count, COALESCE(metadata::text, ''), created_at FROM alerts")
	} else {
		rows, err = db.QueryContext(r.Context(), "SELECT id, severity, type, dedupe_key, COALESCE(affected_service_id::text, ''), owner_user_id, dispatch_count, COALESCE(metadata::text, ''), created_at FROM alerts WHERE owner_user_id = $1", claims.UserID)
	}
	if err != nil {
		ctx.writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer rows.Close()

	type AlertRes struct {
		ID                string `json:"id"`
		Severity          string `json:"severity"`
		Type              string `json:"type"`
		DedupeKey         string `json:"dedupe_key"`
		AffectedServiceID string `json:"affected_service_id,omitempty"`
		OwnerUserID       string `json:"owner_user_id"`
		DispatchCount     int    `json:"dispatch_count"`
		Metadata          string `json:"metadata,omitempty"`
		CreatedAt         string `json:"created_at"`
	}

	alerts := []AlertRes{}
	for rows.Next() {
		var a AlertRes
		var createdAt interface{}
		err := rows.Scan(&a.ID, &a.Severity, &a.Type, &a.DedupeKey, &a.AffectedServiceID, &a.OwnerUserID, &a.DispatchCount, &a.Metadata, &createdAt)
		if err != nil {
			ctx.writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		alerts = append(alerts, a)
	}
	ctx.writeJSON(w, http.StatusOK, alerts)
}

func (ctx *HandlerContext) HandleAuditLogs(w http.ResponseWriter, r *http.Request) {
	claims, err := ctx.getClaims(r)
	if err != nil {
		ctx.writeError(w, http.StatusUnauthorized, err.Error())
		return
	}

	db, err := ctx.getDB(r)
	if err != nil {
		ctx.writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if r.Method != http.MethodGet {
		ctx.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	var rows *sql.Rows
	if claims.Role == "admin" {
		rows, err = db.QueryContext(r.Context(), "SELECT id, COALESCE(actor_user_id::text, ''), action, target_type, target_id, COALESCE(old_values::text, ''), COALESCE(new_values::text, ''), COALESCE(reason, ''), created_at FROM audit_logs")
	} else {
		rows, err = db.QueryContext(r.Context(), "SELECT id, COALESCE(actor_user_id::text, ''), action, target_type, target_id, COALESCE(old_values::text, ''), COALESCE(new_values::text, ''), COALESCE(reason, ''), created_at FROM audit_logs WHERE actor_user_id = $1", claims.UserID)
	}
	if err != nil {
		ctx.writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer rows.Close()

	type AuditLogRes struct {
		ID          string `json:"id"`
		ActorUserID string `json:"actor_user_id"`
		Action      string `json:"action"`
		TargetType  string `json:"target_type"`
		TargetID    string `json:"target_id"`
		OldValues   string `json:"old_values,omitempty"`
		NewValues   string `json:"new_values,omitempty"`
		Reason      string `json:"reason"`
		CreatedAt   string `json:"created_at"`
	}

	logs := []AuditLogRes{}
	for rows.Next() {
		var l AuditLogRes
		var createdAt interface{}
		err := rows.Scan(&l.ID, &l.ActorUserID, &l.Action, &l.TargetType, &l.TargetID, &l.OldValues, &l.NewValues, &l.Reason, &createdAt)
		if err != nil {
			ctx.writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		logs = append(logs, l)
	}
	ctx.writeJSON(w, http.StatusOK, logs)
}
