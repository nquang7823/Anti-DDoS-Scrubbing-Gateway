package handlers

import (
	"encoding/json"
	"net/http"
)

type UDPPortReq struct {
	ID   string `json:"id"`
	Port int    `json:"port"`
}

func (ctx *HandlerContext) HandleUDPPorts(w http.ResponseWriter, r *http.Request) {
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
		rows, err := db.QueryContext(r.Context(), "SELECT id, port, owner_user_id, created_at FROM udp_source_port_blocks")
		if err != nil {
			ctx.writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		defer rows.Close()

		type UDPPortRes struct {
			ID          string `json:"id"`
			Port        int    `json:"port"`
			OwnerUserID string `json:"owner_user_id"`
			CreatedAt   string `json:"created_at"`
		}

		entries := []UDPPortRes{}
		for rows.Next() {
			var entry UDPPortRes
			var createdAt interface{}
			if err := rows.Scan(&entry.ID, &entry.Port, &entry.OwnerUserID, &createdAt); err != nil {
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

		var req UDPPortReq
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
			INSERT INTO udp_source_port_blocks (port, owner_user_id) VALUES ($1, $2) RETURNING id
		`, req.Port, ownerID).Scan(&id)
		if err != nil {
			ctx.writeError(w, http.StatusInternalServerError, err.Error())
			return
		}

		ctx.writeJSON(w, http.StatusCreated, map[string]string{"id": id, "message": "UDP source port blocked successfully", "reason": reason})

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

		_, err = db.ExecContext(r.Context(), "DELETE FROM udp_source_port_blocks WHERE id = $1", id)
		if err != nil {
			ctx.writeError(w, http.StatusInternalServerError, err.Error())
			return
		}

		ctx.writeJSON(w, http.StatusOK, map[string]string{"message": "UDP source port block removed successfully", "reason": reason})

	default:
		ctx.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}
