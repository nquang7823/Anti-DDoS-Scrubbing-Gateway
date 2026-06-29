package handlers

import (
	"encoding/json"
	"net/http"
)

type RuleReq struct {
	ID              string  `json:"id"`
	Priority        int     `json:"priority"`
	Enabled         bool    `json:"enabled"`
	Protocol        int     `json:"protocol"`
	SrcCIDR         *string `json:"src_cidr"`
	DstCIDR         *string `json:"dst_cidr"`
	SrcPortMin      int     `json:"src_port_min"`
	SrcPortMax      int     `json:"src_port_max"`
	DstPortMin      int     `json:"dst_port_min"`
	DstPortMax      int     `json:"dst_port_max"`
	TCPFlagsMask    int     `json:"tcp_flags_mask"`
	TCPFlagsMatch   int     `json:"tcp_flags_match"`
	RateLimitPPS    int     `json:"rate_limit_pps"`
	RateLimitBPS    int64   `json:"rate_limit_bps"`
	Action          int     `json:"action"`
	RedirectIfindex *int    `json:"redirect_ifindex"`
	DestMAC         *string `json:"dest_mac"`
}

func (ctx *HandlerContext) HandleRules(w http.ResponseWriter, r *http.Request) {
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
		rows, err := db.QueryContext(r.Context(), `
			SELECT id, priority, enabled, protocol, COALESCE(src_cidr::text, ''), COALESCE(dst_cidr::text, ''), 
			       src_port_min, src_port_max, dst_port_min, dst_port_max, 
			       tcp_flags_mask, tcp_flags_match, rate_limit_pps, rate_limit_bps, 
			       action, COALESCE(redirect_ifindex, 0), COALESCE(dest_mac::text, ''), owner_user_id 
			FROM rules
		`)
		if err != nil {
			ctx.writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		defer rows.Close()

		type RuleRes struct {
			ID              string `json:"id"`
			Priority        int    `json:"priority"`
			Enabled         bool   `json:"enabled"`
			Protocol        int    `json:"protocol"`
			SrcCIDR         string `json:"src_cidr"`
			DstCIDR         string `json:"dst_cidr"`
			SrcPortMin      int    `json:"src_port_min"`
			SrcPortMax      int    `json:"src_port_max"`
			DstPortMin      int    `json:"dst_port_min"`
			DstPortMax      int    `json:"dst_port_max"`
			TCPFlagsMask    int    `json:"tcp_flags_mask"`
			TCPFlagsMatch   int    `json:"tcp_flags_match"`
			RateLimitPPS    int    `json:"rate_limit_pps"`
			RateLimitBPS    int64  `json:"rate_limit_bps"`
			Action          int    `json:"action"`
			RedirectIfindex int    `json:"redirect_ifindex"`
			DestMAC         string `json:"dest_mac"`
			OwnerUserID     string `json:"owner_user_id"`
		}

		rules := []RuleRes{}
		for rows.Next() {
			var r RuleRes
			var ownerID string
			err := rows.Scan(
				&r.ID, &r.Priority, &r.Enabled, &r.Protocol, &r.SrcCIDR, &r.DstCIDR,
				&r.SrcPortMin, &r.SrcPortMax, &r.DstPortMin, &r.DstPortMax,
				&r.TCPFlagsMask, &r.TCPFlagsMatch, &r.RateLimitPPS, &r.RateLimitBPS,
				&r.Action, &r.RedirectIfindex, &r.DestMAC, &ownerID,
			)
			if err != nil {
				ctx.writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			r.OwnerUserID = ownerID
			rules = append(rules, r)
		}
		ctx.writeJSON(w, http.StatusOK, rules)

	case http.MethodPost:
		reason, err := ctx.getAuditReason(r)
		if err != nil {
			ctx.writeError(w, http.StatusBadRequest, err.Error())
			return
		}

		var req RuleReq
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
			INSERT INTO rules (
				priority, enabled, protocol, src_cidr, dst_cidr, 
				src_port_min, src_port_max, dst_port_min, dst_port_max, 
				tcp_flags_mask, tcp_flags_match, rate_limit_pps, rate_limit_bps, 
				action, redirect_ifindex, dest_mac, owner_user_id
			)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17) RETURNING id
		`, req.Priority, req.Enabled, req.Protocol, req.SrcCIDR, req.DstCIDR,
			req.SrcPortMin, req.SrcPortMax, req.DstPortMin, req.DstPortMax,
			req.TCPFlagsMask, req.TCPFlagsMatch, req.RateLimitPPS, req.RateLimitBPS,
			req.Action, req.RedirectIfindex, req.DestMAC, ownerID).Scan(&id)
		if err != nil {
			ctx.writeError(w, http.StatusInternalServerError, err.Error())
			return
		}

		ctx.writeJSON(w, http.StatusCreated, map[string]string{"id": id, "message": "Rule created successfully", "reason": reason})

	case http.MethodPut:
		reason, err := ctx.getAuditReason(r)
		if err != nil {
			ctx.writeError(w, http.StatusBadRequest, err.Error())
			return
		}

		var req RuleReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			ctx.writeError(w, http.StatusBadRequest, err.Error())
			return
		}

		_, err = db.ExecContext(r.Context(), `
			UPDATE rules 
			SET priority = $1, enabled = $2, protocol = $3, src_cidr = $4, dst_cidr = $5, 
			    src_port_min = $6, src_port_max = $7, dst_port_min = $8, dst_port_max = $9, 
			    tcp_flags_mask = $10, tcp_flags_match = $11, rate_limit_pps = $12, rate_limit_bps = $13, 
			    action = $14, redirect_ifindex = $15, dest_mac = $16 
			WHERE id = $17
		`, req.Priority, req.Enabled, req.Protocol, req.SrcCIDR, req.DstCIDR,
			req.SrcPortMin, req.SrcPortMax, req.DstPortMin, req.DstPortMax,
			req.TCPFlagsMask, req.TCPFlagsMatch, req.RateLimitPPS, req.RateLimitBPS,
			req.Action, req.RedirectIfindex, req.DestMAC, req.ID)
		if err != nil {
			ctx.writeError(w, http.StatusInternalServerError, err.Error())
			return
		}

		ctx.writeJSON(w, http.StatusOK, map[string]string{"message": "Rule updated successfully", "reason": reason})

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

		_, err = db.ExecContext(r.Context(), "DELETE FROM rules WHERE id = $1", id)
		if err != nil {
			ctx.writeError(w, http.StatusInternalServerError, err.Error())
			return
		}

		ctx.writeJSON(w, http.StatusOK, map[string]string{"message": "Rule deleted successfully", "reason": reason})

	default:
		ctx.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}
