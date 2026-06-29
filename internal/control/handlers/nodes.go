package handlers

import (
	"net/http"
)

type NodeRes struct {
	ID        string `json:"id"`
	Hostname  string `json:"hostname"`
	IPAddress string `json:"ip_address"`
	Status    string `json:"status"`
	Version   string `json:"version"`
}

func (ctx *HandlerContext) HandleNodes(w http.ResponseWriter, r *http.Request) {
	claims, err := ctx.getClaims(r)
	if err != nil {
		ctx.writeError(w, http.StatusUnauthorized, err.Error())
		return
	}

	if claims.Role != "admin" {
		ctx.writeError(w, http.StatusForbidden, "Forbidden: admin role required")
		return
	}

	if r.Method != http.MethodGet {
		ctx.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// Return mock active scrubbing node agents
	nodes := []NodeRes{
		{
			ID:        "node-01",
			Hostname:  "scrubbing-node-us-east",
			IPAddress: "10.0.0.10",
			Status:    "online",
			Version:   "v1.0.0",
		},
		{
			ID:        "node-02",
			Hostname:  "scrubbing-node-us-west",
			IPAddress: "10.0.0.20",
			Status:    "online",
			Version:   "v1.0.0",
		},
	}

	ctx.writeJSON(w, http.StatusOK, nodes)
}
