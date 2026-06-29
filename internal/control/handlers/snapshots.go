package handlers

import (
	"encoding/json"
	"net/http"
)

func (ctx *HandlerContext) HandleSnapshots(w http.ResponseWriter, r *http.Request) {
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

	ownerID := claims.UserID
	if claims.IsImpersonation && claims.ViewOwnerUserID != nil {
		ownerID = *claims.ViewOwnerUserID
	}

	switch r.Method {
	case http.MethodGet:
		id := r.URL.Query().Get("id")
		if id != "" {
			// Detailed snapshot JSON (restore/view payload)
			var snapshotJSON string
			err := db.QueryRowContext(r.Context(), "SELECT snapshot::text FROM policy_snapshots WHERE id = $1", id).Scan(&snapshotJSON)
			if err != nil {
				ctx.writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(snapshotJSON))
			return
		}

		// List snapshots
		rows, err := db.QueryContext(r.Context(), "SELECT id, version, sha256, signature, owner_user_id, created_at FROM policy_snapshots")
		if err != nil {
			ctx.writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		defer rows.Close()

		type SnapshotRes struct {
			ID          string `json:"id"`
			Version     int    `json:"version"`
			SHA256      string `json:"sha256"`
			Signature   string `json:"signature"`
			OwnerUserID string `json:"owner_user_id"`
			CreatedAt   string `json:"created_at"`
		}

		list := []SnapshotRes{}
		for rows.Next() {
			var s SnapshotRes
			var createdAt interface{}
			if err := rows.Scan(&s.ID, &s.Version, &s.SHA256, &s.Signature, &s.OwnerUserID, &createdAt); err != nil {
				ctx.writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			list = append(list, s)
		}
		ctx.writeJSON(w, http.StatusOK, list)

	case http.MethodPost:
		reason, err := ctx.getAuditReason(r)
		if err != nil {
			ctx.writeError(w, http.StatusBadRequest, err.Error())
			return
		}

		// Compile the policy snapshot for this tenant
		snapshot, err := ctx.Compiler.Compile(ownerID)
		if err != nil {
			ctx.writeError(w, http.StatusInternalServerError, err.Error())
			return
		}

		snapshotJSON, err := json.Marshal(snapshot)
		if err != nil {
			ctx.writeError(w, http.StatusInternalServerError, err.Error())
			return
		}

		var id string
		err = db.QueryRowContext(r.Context(), `
			INSERT INTO policy_snapshots (version, sha256, signature, snapshot, owner_user_id) 
			VALUES ($1, $2, $3, $4, $5) RETURNING id
		`, snapshot.Version, snapshot.SHA256, snapshot.Signature, snapshotJSON, ownerID).Scan(&id)
		if err != nil {
			ctx.writeError(w, http.StatusInternalServerError, err.Error())
			return
		}

		ctx.writeJSON(w, http.StatusCreated, map[string]interface{}{
			"id":       id,
			"version":  snapshot.Version,
			"sha256":   snapshot.SHA256,
			"message":  "Policy snapshot compiled and saved successfully",
			"reason":   reason,
			"snapshot": snapshot,
		})

	default:
		ctx.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}
