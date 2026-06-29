package auth

import (
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

func (a *Auth) CreateImpersonationToken(adminID, targetUserID uuid.UUID, reason string) (string, error) {
	// 1. Write admin_impersonation_logs entry into DB
	_, err := a.db.Exec(
		"INSERT INTO admin_impersonation_logs (admin_user_id, target_user_id, reason) VALUES ($1, $2, $3)",
		adminID, targetUserID, reason,
	)
	if err != nil {
		return "", err
	}

	// 2. Lookup target user role to match claims
	var targetRole string
	err = a.db.QueryRow("SELECT role FROM app_users WHERE id = $1", targetUserID).Scan(&targetRole)
	if err != nil {
		// Fallback to "user" if not found
		targetRole = "user"
	}

	// 3. Setup claims with 15-minute TTL
	expiresAt := time.Now().Add(15 * time.Minute)
	claims := Claims{
		UserID:          targetUserID,
		Role:            targetRole,
		ViewOwnerUserID: &targetUserID,
		AdminUserID:     &adminID,
		IsImpersonation: true,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(expiresAt),
		},
	}

	// 4. Generate signed token
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signedToken, err := token.SignedString(a.jwtSecret)
	if err != nil {
		return "", err
	}

	return signedToken, nil
}
