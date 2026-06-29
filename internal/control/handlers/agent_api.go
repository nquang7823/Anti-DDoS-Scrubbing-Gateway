package handlers

import (
	"net/http"
)

func (ctx *HandlerContext) HandleAgentSnapshot(w http.ResponseWriter, r *http.Request) {
	claims, err := ctx.getClaims(r)
	if err != nil {
		ctx.writeError(w, http.StatusUnauthorized, err.Error())
		return
	}

	ownerID := claims.UserID
	if claims.IsImpersonation && claims.ViewOwnerUserID != nil {
		ownerID = *claims.ViewOwnerUserID
	}

	if r.Method != http.MethodGet {
		ctx.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// Compile on the fly to return to agent
	snapshot, err := ctx.Compiler.Compile(ownerID)
	if err != nil {
		ctx.writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	ctx.writeJSON(w, http.StatusOK, snapshot)
}
