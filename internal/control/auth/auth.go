package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

type User struct {
	ID           uuid.UUID
	Username     string
	PasswordHash string
	Role         string
	Status       string
	CreatedAt    time.Time
}

type Claims struct {
	UserID          uuid.UUID  `json:"user_id"`
	Role            string     `json:"role"`
	ViewOwnerUserID *uuid.UUID `json:"view_owner_user_id,omitempty"`
	AdminUserID     *uuid.UUID `json:"admin_user_id,omitempty"`
	IsImpersonation bool       `json:"is_impersonation"`
	jwt.RegisteredClaims
}

type Auth struct {
	db        *sql.DB
	jwtSecret []byte
}

func NewAuth(db *sql.DB, jwtSecret []byte) *Auth {
	return &Auth{
		db:        db,
		jwtSecret: jwtSecret,
	}
}

func (a *Auth) Register(username, password, role string) (*User, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return nil, err
	}

	user := &User{
		Username:     username,
		PasswordHash: string(hash),
		Role:         role,
		Status:       "active",
	}

	err = a.db.QueryRow(
		"INSERT INTO app_users (username, password_hash, role, status) VALUES ($1, $2, $3, $4) RETURNING id, created_at",
		user.Username, user.PasswordHash, user.Role, user.Status,
	).Scan(&user.ID, &user.CreatedAt)
	if err != nil {
		return nil, err
	}

	return user, nil
}

func (a *Auth) Login(username, password string) (string, error) {
	var user User
	err := a.db.QueryRow(
		"SELECT id, password_hash, role, status FROM app_users WHERE username = $1",
		username,
	).Scan(&user.ID, &user.PasswordHash, &user.Role, &user.Status)
	if err != nil {
		return "", err
	}

	if user.Status == "suspended" {
		return "", errors.New("user account suspended")
	}

	err = bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password))
	if err != nil {
		return "", errors.New("invalid password")
	}

	// Session token generation: 32-byte CSPRNG -> SHA-256 hash -> stored in user_sessions
	sessionToken := make([]byte, 32)
	if _, err := rand.Read(sessionToken); err != nil {
		return "", err
	}
	tokenHex := hex.EncodeToString(sessionToken)
	hash := sha256.Sum256([]byte(tokenHex))
	tokenHash := hex.EncodeToString(hash[:])

	expiresAt := time.Now().Add(24 * time.Hour)
	_, err = a.db.Exec(
		"INSERT INTO user_sessions (user_id, token_hash, expires_at) VALUES ($1, $2, $3)",
		user.ID, tokenHash, expiresAt,
	)
	if err != nil {
		return "", err
	}

	// JWT token generation
	claims := Claims{
		UserID: user.ID,
		Role:   user.Role,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(expiresAt),
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signedToken, err := token.SignedString(a.jwtSecret)
	if err != nil {
		return "", err
	}

	return signedToken, nil
}

func (a *Auth) ValidateJWT(tokenString string) (*Claims, error) {
	token, err := jwt.ParseWithClaims(tokenString, &Claims{}, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, jwt.ErrSignatureInvalid
		}
		return a.jwtSecret, nil
	})
	if err != nil {
		return nil, err
	}

	if claims, ok := token.Claims.(*Claims); ok && token.Valid {
		return claims, nil
	}

	return nil, jwt.ErrSignatureInvalid
}
