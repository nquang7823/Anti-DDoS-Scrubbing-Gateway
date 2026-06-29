package auth

import (
	"database/sql"
	"os"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	_ "github.com/lib/pq"
)

func getTestDB(t *testing.T) *sql.DB {
	connStr := os.Getenv("DATABASE_URL")
	if connStr == "" {
		connStr = "postgres://postgres:postgres@localhost:5432/antiddos?sslmode=disable"
	}
	db, err := sql.Open("postgres", connStr)
	if err != nil {
		t.Fatalf("Database connection failed: %v", err)
	}
	return db
}

func TestAuthRegisterAndLogin(t *testing.T) {
	db := getTestDB(t)
	defer db.Close()

	jwtSecret := []byte("test_secret_key_1234567890_long_enough")
	a := NewAuth(db, jwtSecret)

	username := "test_auth_user_" + uuid.New().String()[:8]
	password := "super_secret_password"

	// Cleanup user at the end
	t.Cleanup(func() {
		_, _ = db.Exec("DELETE FROM app_users WHERE username = $1", username)
	})

	// 1. Register test
	user, err := a.Register(username, password, "user")
	if err != nil {
		t.Fatalf("Register failed: %v", err)
	}
	if user.Username != username {
		t.Errorf("Expected username %s, got %s", username, user.Username)
	}

	// 2. Login test success
	token, err := a.Login(username, password)
	if err != nil {
		t.Fatalf("Login failed: %v", err)
	}
	if token == "" {
		t.Fatal("Expected non-empty JWT token")
	}

	// 3. Login test fail (wrong password)
	_, err = a.Login(username, "wrong_password")
	if err == nil {
		t.Error("Expected login to fail with wrong password")
	}

	// 4. Validate JWT success
	claims, err := a.ValidateJWT(token)
	if err != nil {
		t.Fatalf("JWT validation failed: %v", err)
	}
	if claims.Role != "user" {
		t.Errorf("Expected role 'user', got %s", claims.Role)
	}

	// 5. Validate JWT invalid
	_, err = a.ValidateJWT("invalid.token.string")
	if err == nil {
		t.Error("Expected validation to fail for invalid token")
	}

	// 6. Session token generation verification (T7 requirement)
	var sessionCount int
	err = db.QueryRow("SELECT COUNT(*) FROM user_sessions WHERE user_id = $1", user.ID).Scan(&sessionCount)
	if err != nil {
		t.Fatalf("Failed to query user_sessions: %v", err)
	}
	if sessionCount != 1 {
		t.Errorf("Expected 1 session for user, got %d", sessionCount)
	}
}

func TestJWTExpired(t *testing.T) {
	jwtSecret := []byte("test_secret_key_1234567890_long_enough")
	a := NewAuth(nil, jwtSecret)

	// Create an expired token manually
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"user_id": uuid.New().String(),
		"role":    "user",
		"exp":     time.Now().Add(-1 * time.Hour).Unix(),
	})
	tokenStr, err := token.SignedString(jwtSecret)
	if err != nil {
		t.Fatalf("Failed to sign expired token: %v", err)
	}

	_, err = a.ValidateJWT(tokenStr)
	if err == nil {
		t.Error("Expected validation to fail for expired token")
	}
}
