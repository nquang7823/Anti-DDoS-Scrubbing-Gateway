package handlers

import (
	"encoding/json"
	"net/http"
)

type WhitelistReq struct {
	ID   string `json:"id"`
	CIDR string `json:"cidr"`
}

func (ctx *HandlerContext) HandleWhitelist(w http.ResponseWriter, r *http.Request) {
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
		rows, err := db.QueryContext(r.Context(), "SELECT id, cidr::text, owner_user_id, created_at FROM whitelist")
		if err != nil {
			ctx.writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		defer rows.Close()

		type WhitelistRes struct {
			ID          string `json:"id"`
			CIDR        string `json:"cidr"`
			OwnerUserID string `json:"owner_user_id"`
			CreatedAt   string `json:"created_at"`
		}

		entries := []WhitelistRes{}
		for rows.Next() {
			var entry WhitelistRes
			var createdAt interface{}
			if err := rows.Scan(&entry.ID, &entry.CIDR, &entry.OwnerUserID, &createdAt); err != nil {
				ctx.writeError(w, http.StatusInternalServerError, err.Error())
				return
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

		var req WhitelistReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			ctx.writeError(w, http.StatusBadRequest, err.Error())
			return
		}

		ownerID := claims.UserID
		if claims.IsImpersonation && claims.ViewOwnerUserID != nil {
			ownerID = *claims.ViewOwnerUserID
		}

		var id string
		err = db.QueryRowContext(r.Context(), `
			INSERT INTO whitelist (cidr, owner_user_id) VALUES ($1, $2) RETURNING id
		`, req.CIDR, ownerID).Scan(&id)
		if err != nil {
			ctx.writeError(w, http.StatusInternalServerError, err.Error())
			return
		}

		ctx.writeJSON(w, http.StatusCreated, map[string]string{"id": id, "message": "IP added to whitelist successfully", "reason": reason})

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

		_, err = db.ExecContext(r.Context(), "DELETE FROM whitelist WHERE id = $1", id)
		if err != nil {
			ctx.writeError(w, http.StatusInternalServerError, err.Error())
			return
		}

		ctx.writeJSON(w, http.StatusOK, map[string]string{"message": "IP removed from whitelist successfully", "reason": reason})

	default:
		ctx.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}
