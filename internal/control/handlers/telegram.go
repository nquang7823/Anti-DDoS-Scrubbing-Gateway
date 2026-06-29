package handlers

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
)

type TelegramReq struct {
	ID       string `json:"id"`
	BotToken string `json:"bot_token"`
	ChatID   string `json:"chat_id"`
	Enabled  bool   `json:"enabled"`
}

func (ctx *HandlerContext) HandleTelegramConfig(w http.ResponseWriter, r *http.Request) {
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
		rows, err := db.QueryContext(r.Context(), "SELECT id, chat_id, enabled, owner_user_id, created_at FROM telegram_configs")
		if err != nil {
			ctx.writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		defer rows.Close()

		type TelegramRes struct {
			ID          string `json:"id"`
			BotToken    string `json:"bot_token"` // Masked in response
			ChatID      string `json:"chat_id"`
			Enabled     bool   `json:"enabled"`
			OwnerUserID string `json:"owner_user_id"`
			CreatedAt   string `json:"created_at"`
		}

		configs := []TelegramRes{}
		for rows.Next() {
			var tc TelegramRes
			var createdAt interface{}
			if err := rows.Scan(&tc.ID, &tc.ChatID, &tc.Enabled, &tc.OwnerUserID, &createdAt); err != nil {
				ctx.writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			tc.BotToken = "*****" // Mask sensitive field in response
			configs = append(configs, tc)
		}
		ctx.writeJSON(w, http.StatusOK, configs)

	case http.MethodPost:
		reason, err := ctx.getAuditReason(r)
		if err != nil {
			ctx.writeError(w, http.StatusBadRequest, err.Error())
			return
		}

		var req TelegramReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			ctx.writeError(w, http.StatusBadRequest, err.Error())
			return
		}

		ownerID := claims.UserID
		if claims.IsImpersonation && claims.ViewOwnerUserID != nil {
			ownerID = *claims.ViewOwnerUserID
		}

		// Encrypt sensitive bot token before storing
		ciphertext, err := ctx.Encryptor.Encrypt([]byte(req.BotToken))
		if err != nil {
			ctx.writeError(w, http.StatusInternalServerError, "Failed to encrypt bot token")
			return
		}
		encryptedToken := hex.EncodeToString(ciphertext)

		var id string
		err = db.QueryRowContext(r.Context(), `
			INSERT INTO telegram_configs (bot_token, chat_id, enabled, owner_user_id) 
			VALUES ($1, $2, $3, $4) RETURNING id
		`, encryptedToken, req.ChatID, req.Enabled, ownerID).Scan(&id)
		if err != nil {
			ctx.writeError(w, http.StatusInternalServerError, err.Error())
			return
		}

		ctx.writeJSON(w, http.StatusCreated, map[string]string{"id": id, "message": "Telegram config created successfully", "reason": reason})

	case http.MethodPut:
		reason, err := ctx.getAuditReason(r)
		if err != nil {
			ctx.writeError(w, http.StatusBadRequest, err.Error())
			return
		}

		var req TelegramReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			ctx.writeError(w, http.StatusBadRequest, err.Error())
			return
		}

		// Encrypt sensitive bot token before storing
		ciphertext, err := ctx.Encryptor.Encrypt([]byte(req.BotToken))
		if err != nil {
			ctx.writeError(w, http.StatusInternalServerError, "Failed to encrypt bot token")
			return
		}
		encryptedToken := hex.EncodeToString(ciphertext)

		_, err = db.ExecContext(r.Context(), `
			UPDATE telegram_configs 
			SET bot_token = $1, chat_id = $2, enabled = $3 
			WHERE id = $4
		`, encryptedToken, req.ChatID, req.Enabled, req.ID)
		if err != nil {
			ctx.writeError(w, http.StatusInternalServerError, err.Error())
			return
		}

		ctx.writeJSON(w, http.StatusOK, map[string]string{"message": "Telegram config updated successfully", "reason": reason})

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

		_, err = db.ExecContext(r.Context(), "DELETE FROM telegram_configs WHERE id = $1", id)
		if err != nil {
			ctx.writeError(w, http.StatusInternalServerError, err.Error())
			return
		}

		ctx.writeJSON(w, http.StatusOK, map[string]string{"message": "Telegram config deleted successfully", "reason": reason})

	default:
		ctx.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}
