package auth

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestCreateImpersonationToken(t *testing.T) {
	db := getTestDB(t)
	defer db.Close()

	jwtSecret := []byte("test_impersonation_secret_1234567890")
	a := NewAuth(db, jwtSecret)

	adminID := uuid.New()
	targetID := uuid.New()

	// Insert temporary users to satisfy foreign key constraints
	_, err := db.Exec("INSERT INTO app_users (id, username, password_hash, role, status) VALUES ($1, $2, $3, $4, $5)",
		adminID, "admin_imp_test_"+adminID.String()[:8], "hash", "admin", "active")
	if err != nil {
		t.Fatalf("Failed to create test admin user: %v", err)
	}
	_, err = db.Exec("INSERT INTO app_users (id, username, password_hash, role, status) VALUES ($1, $2, $3, $4, $5)",
		targetID, "user_imp_test_"+targetID.String()[:8], "hash", "user", "active")
	if err != nil {
		t.Fatalf("Failed to create test target user: %v", err)
	}

	t.Cleanup(func() {
		_, _ = db.Exec("DELETE FROM app_users WHERE id IN ($1, $2)", adminID, targetID)
	})

	reason := "Investigating packet loss config"

	// 1. Token generation
	tokenStr, err := a.CreateImpersonationToken(adminID, targetID, reason)
	if err != nil {
		t.Fatalf("CreateImpersonationToken failed: %v", err)
	}
	if tokenStr == "" {
		t.Fatal("Expected non-empty token string")
	}

	// 2. Claims extraction
	claims, err := a.ValidateJWT(tokenStr)
	if err != nil {
		t.Fatalf("Failed to validate impersonation token: %v", err)
	}
	if !claims.IsImpersonation {
		t.Error("Expected claims.IsImpersonation to be true")
	}
	if claims.AdminUserID == nil || *claims.AdminUserID != adminID {
		t.Errorf("Expected AdminUserID to be %v, got %v", adminID, claims.AdminUserID)
	}
	if claims.ViewOwnerUserID == nil || *claims.ViewOwnerUserID != targetID {
		t.Errorf("Expected ViewOwnerUserID to be %v, got %v", targetID, claims.ViewOwnerUserID)
	}
	if claims.UserID != targetID {
		t.Errorf("Expected UserID to be set to targetID %v, got %v", targetID, claims.UserID)
	}

	// 3. TTL validation (claims.ExpiresAt must be at most 15 minutes in the future)
	expiresAt := claims.ExpiresAt.Time
	maxAllowedExpiry := time.Now().Add(15*time.Minute + 10*time.Second)
	if expiresAt.After(maxAllowedExpiry) {
		t.Errorf("Expected token expiry to be within 15 minutes, got %v", expiresAt)
	}

	// 4. DB Logging check
	var loggedReason string
	err = db.QueryRow("SELECT reason FROM admin_impersonation_logs WHERE admin_user_id = $1 AND target_user_id = $2", adminID, targetID).Scan(&loggedReason)
	if err != nil {
		t.Fatalf("Failed to query impersonation logs: %v", err)
	}
	if loggedReason != reason {
		t.Errorf("Expected logged reason '%s', got '%s'", reason, loggedReason)
	}
}
