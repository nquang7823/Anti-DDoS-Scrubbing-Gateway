package handlers

import (
	"encoding/json"
	"net/http"

	"github.com/lib/pq"
)

type ServiceReq struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	BackendCIDR     string   `json:"backend_cidr"`
	Protocol        string   `json:"protocol"`
	AllowedPorts    []int64  `json:"allowed_ports"`
	OutputInterface string   `json:"output_interface"`
}

func (ctx *HandlerContext) HandleServices(w http.ResponseWriter, r *http.Request) {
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
		rows, err := db.QueryContext(r.Context(), "SELECT id, name, backend_cidr::text, protocol, allowed_ports, output_interface, owner_user_id, created_at FROM services")
		if err != nil {
			ctx.writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		defer rows.Close()

		type ServiceRes struct {
			ID              string   `json:"id"`
			Name            string   `json:"name"`
			BackendCIDR     string   `json:"backend_cidr"`
			Protocol        string   `json:"protocol"`
			AllowedPorts    []int64  `json:"allowed_ports"`
			OutputInterface string   `json:"output_interface"`
			OwnerUserID     string   `json:"owner_user_id"`
			CreatedAt       string   `json:"created_at"`
		}

		services := []ServiceRes{}
		for rows.Next() {
			var s ServiceRes
			var ports []int64
			var createdAt interface{}
			var ownerID string
			if err := rows.Scan(&s.ID, &s.Name, &s.BackendCIDR, &s.Protocol, pq.Array(&ports), &s.OutputInterface, &ownerID, &createdAt); err != nil {
				ctx.writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			s.AllowedPorts = ports
			s.OwnerUserID = ownerID
			services = append(services, s)
		}
		ctx.writeJSON(w, http.StatusOK, services)

	case http.MethodPost:
		reason, err := ctx.getAuditReason(r)
		if err != nil {
			ctx.writeError(w, http.StatusBadRequest, err.Error())
			return
		}

		var req ServiceReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			ctx.writeError(w, http.StatusBadRequest, err.Error())
			return
		}

		var id string
		ownerID := claims.UserID
		if claims.IsImpersonation && claims.ViewOwnerUserID != nil {
			ownerID = *claims.ViewOwnerUserID
		}

		err = db.QueryRowContext(r.Context(), `
			INSERT INTO services (name, backend_cidr, protocol, allowed_ports, output_interface, owner_user_id)
			VALUES ($1, $2, $3, $4, $5, $6) RETURNING id
		`, req.Name, req.BackendCIDR, req.Protocol, pq.Array(req.AllowedPorts), req.OutputInterface, ownerID).Scan(&id)
		if err != nil {
			ctx.writeError(w, http.StatusInternalServerError, err.Error())
			return
		}

		ctx.writeJSON(w, http.StatusCreated, map[string]string{"id": id, "message": "Service created successfully", "reason": reason})

	case http.MethodPut:
		reason, err := ctx.getAuditReason(r)
		if err != nil {
			ctx.writeError(w, http.StatusBadRequest, err.Error())
			return
		}

		var req ServiceReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			ctx.writeError(w, http.StatusBadRequest, err.Error())
			return
		}

		_, err = db.ExecContext(r.Context(), `
			UPDATE services 
			SET name = $1, backend_cidr = $2, protocol = $3, allowed_ports = $4, output_interface = $5 
			WHERE id = $6
		`, req.Name, req.BackendCIDR, req.Protocol, pq.Array(req.AllowedPorts), req.OutputInterface, req.ID)
		if err != nil {
			ctx.writeError(w, http.StatusInternalServerError, err.Error())
			return
		}

		ctx.writeJSON(w, http.StatusOK, map[string]string{"message": "Service updated successfully", "reason": reason})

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

		_, err = db.ExecContext(r.Context(), "DELETE FROM services WHERE id = $1", id)
		if err != nil {
			ctx.writeError(w, http.StatusInternalServerError, err.Error())
			return
		}

		ctx.writeJSON(w, http.StatusOK, map[string]string{"message": "Service deleted successfully", "reason": reason})

	default:
		ctx.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}
