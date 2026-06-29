package handlers

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"time"
)

type BlacklistReq struct {
	ID          string  `json:"id"`
	CIDR        string  `json:"cidr"`
	SourceType  int     `json:"source_type"`
	ExpiryTime  *int64  `json:"expiry_time"`
	Description *string `json:"description"`
}

func (ctx *HandlerContext) HandleBlacklist(w http.ResponseWriter, r *http.Request) {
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

	switch r.Method {
	case http.MethodGet:
		var rows *sql.Rows
		if claims.Role == "admin" {
			rows, err = db.QueryContext(r.Context(), "SELECT id, cidr::text, source_type, expiry_time, owner_user_id, description, created_at FROM blacklist")
		} else {
			// Normal users can only see their own manual entries OR global blacklist entries (owner_user_id is NULL)
			rows, err = db.QueryContext(r.Context(), "SELECT id, cidr::text, source_type, expiry_time, owner_user_id, description, created_at FROM blacklist WHERE owner_user_id = $1 OR owner_user_id IS NULL", claims.UserID)
		}
		if err != nil {
			ctx.writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		defer rows.Close()

		type BlacklistRes struct {
			ID          string  `json:"id"`
			CIDR        string  `json:"cidr"`
			SourceType  int     `json:"source_type"`
			ExpiryTime  int64   `json:"expiry_time"`
			OwnerUserID string  `json:"owner_user_id"`
			Description string  `json:"description"`
			CreatedAt   string  `json:"created_at"`
		}

		entries := []BlacklistRes{}
		for rows.Next() {
			var entry BlacklistRes
			var expiry sql.NullTime
			var desc sql.NullString
			var ownerID sql.NullString
			var createdAt interface{}
			err := rows.Scan(&entry.ID, &entry.CIDR, &entry.SourceType, &expiry, &ownerID, &desc, &createdAt)
			if err != nil {
				ctx.writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			if expiry.Valid {
				entry.ExpiryTime = expiry.Time.UnixNano()
			}
			if desc.Valid {
				entry.Description = desc.String
			}
			if ownerID.Valid {
				entry.OwnerUserID = ownerID.String
			}
			entries = append(entries, entry)
		}
		ctx.writeJSON(w, http.StatusOK, entries)

	case http.MethodPost:
		reason, err := ctx.getAuditReason(r)
		if err != nil {
			ctx.writeError(w, http.StatusBadRequest, err.Error())
			return
		}

		var req BlacklistReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			ctx.writeError(w, http.StatusBadRequest, err.Error())
			return
		}

		ownerID := claims.UserID
		if claims.IsImpersonation && claims.ViewOwnerUserID != nil {
			ownerID = *claims.ViewOwnerUserID
		}

		var expiry sql.NullTime
		if req.ExpiryTime != nil && *req.ExpiryTime > 0 {
			expiry.Valid = true
			if *req.ExpiryTime > 1e12 {
				expiry.Time = time.Unix(0, *req.ExpiryTime)
			} else {
				expiry.Time = time.Unix(*req.ExpiryTime, 0)
			}
		}

		var id string
		err = db.QueryRowContext(r.Context(), `
			INSERT INTO blacklist (cidr, source_type, expiry_time, owner_user_id, description) 
			VALUES ($1, $2, $3, $4, $5) RETURNING id
		`, req.CIDR, req.SourceType, expiry, ownerID, req.Description).Scan(&id)
		if err != nil {
			ctx.writeError(w, http.StatusInternalServerError, err.Error())
			return
		}

		ctx.writeJSON(w, http.StatusCreated, map[string]string{"id": id, "message": "IP added to blacklist successfully", "reason": reason})

	case http.MethodDelete:
		reason, err := ctx.getAuditReason(r)
		if err != nil {
			ctx.writeError(w, http.StatusBadRequest, err.Error())
			return
		}

		id := r.URL.Query().Get("id")
		if id == "" {
			ctx.writeError(w, http.StatusBadRequest, "id parameter is required")
			return
		}

		_, err = db.ExecContext(r.Context(), "DELETE FROM blacklist WHERE id = $1", id)
		if err != nil {
			ctx.writeError(w, http.StatusInternalServerError, err.Error())
			return
		}

		ctx.writeJSON(w, http.StatusOK, map[string]string{"message": "IP removed from blacklist successfully", "reason": reason})

	default:
		ctx.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}
