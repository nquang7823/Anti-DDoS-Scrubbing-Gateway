package handlers

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/google/uuid"
	_ "github.com/lib/pq"

	"github.com/antiddos/scrubbing-gateway/internal/control/auth"
	"github.com/antiddos/scrubbing-gateway/internal/control/crypto"
	"github.com/antiddos/scrubbing-gateway/internal/control/middleware"
	"github.com/antiddos/scrubbing-gateway/internal/control/policy"
)

func getSuperuserDB(t *testing.T) *sql.DB {
	connStr := os.Getenv("DATABASE_URL")
	if connStr == "" {
		connStr = "postgres://postgres:postgres@localhost:5432/antiddos?sslmode=disable"
	}
	db, err := sql.Open("postgres", connStr)
	if err != nil {
		t.Fatalf("Database connection failed: %v", err)
	}
	db.SetMaxOpenConns(1)
	return db
}

func setupRLSDB(t *testing.T, superuserDB *sql.DB) *sql.DB {
	_, _ = superuserDB.Exec("REASSIGN OWNED BY test_handlers_rls_user TO postgres")
	_, _ = superuserDB.Exec("DROP OWNED BY test_handlers_rls_user")
	_, _ = superuserDB.Exec("DROP ROLE IF EXISTS test_handlers_rls_user")

	_, err := superuserDB.Exec("CREATE ROLE test_handlers_rls_user WITH LOGIN PASSWORD 'test_handlers_rls_pass'")
	if err != nil {
		t.Fatalf("Failed to create test handlers role: %v", err)
	}

	_, err = superuserDB.Exec("GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO test_handlers_rls_user")
	if err != nil {
		t.Fatalf("Failed to grant privileges to test handlers role: %v", err)
	}
	_, err = superuserDB.Exec("GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO test_handlers_rls_user")
	if err != nil {
		t.Fatalf("Failed to grant sequence privileges: %v", err)
	}

	connStr := "postgres://test_handlers_rls_user:test_handlers_rls_pass@localhost:5432/antiddos?sslmode=disable"
	rlsDB, err := sql.Open("postgres", connStr)
	if err != nil {
		t.Fatalf("Failed to connect as test handlers role: %v", err)
	}

	t.Cleanup(func() {
		rlsDB.Close()
		_, _ = superuserDB.Exec("REASSIGN OWNED BY test_handlers_rls_user TO postgres")
		_, _ = superuserDB.Exec("DROP OWNED BY test_handlers_rls_user")
		_, _ = superuserDB.Exec("DROP ROLE IF EXISTS test_handlers_rls_user")
	})

	return rlsDB
}

func setupTestContext(t *testing.T, db *sql.DB) *HandlerContext {
	jwtSecret := []byte("my_super_secret_test_key_123456789")
	os.Setenv("ANTIDDOS_ENCRYPTION_KEY", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

	authSvc := auth.NewAuth(db, jwtSecret)
	encSvc, err := crypto.NewEncryptor()
	if err != nil {
		t.Fatalf("Failed to create encryptor: %v", err)
	}
	compSvc := policy.NewCompiler(db, nil)

	return &HandlerContext{
		DB:        db,
		Auth:      authSvc,
		Encryptor: encSvc,
		Compiler:  compSvc,
	}
}

func registerTestUser(t *testing.T, ctx *HandlerContext, username, role string) (uuid.UUID, string) {
	u, err := ctx.Auth.Register(username, "testpass123", role)
	if err != nil {
		t.Fatalf("Failed to register user: %v", err)
	}
	return u.ID, username
}

func loginTestUser(t *testing.T, ctx *HandlerContext, username string) string {
	token, err := ctx.Auth.Login(username, "testpass123")
	if err != nil {
		t.Fatalf("Failed to login: %v", err)
	}
	return token
}

func allocateIP(t *testing.T, db *sql.DB, userID uuid.UUID, cidr string) {
	_, err := db.Exec("INSERT INTO tenant_ip_allocations (user_id, cidr) VALUES ($1, $2)", userID, cidr)
	if err != nil {
		t.Fatalf("Failed to allocate IP: %v", err)
	}
}

func clearTables(t *testing.T, db *sql.DB) {
	_, _ = db.Exec("DELETE FROM rules")
	_, _ = db.Exec("DELETE FROM whitelist")
	_, _ = db.Exec("DELETE FROM blacklist")
	_, _ = db.Exec("DELETE FROM services")
	_, _ = db.Exec("DELETE FROM tenant_ip_allocations")
	_, _ = db.Exec("DELETE FROM app_users")
}

func TestHandlersSuite(t *testing.T) {
	superuserDB := getSuperuserDB(t)
	defer superuserDB.Close()

	// Clear tables before setting up non-superuser connection
	clearTables(t, superuserDB)

	db := setupRLSDB(t, superuserDB)
	ctx := setupTestContext(t, db)

	// Create User A, User B, Admin
	userAID, userAname := registerTestUser(t, ctx, "usera_hand", "user")
	userBID, userBname := registerTestUser(t, ctx, "userb_hand", "user")
	adminID, adminName := registerTestUser(t, ctx, "admin_hand", "admin")

	allocateIP(t, db, userAID, "192.168.10.0/24")
	allocateIP(t, db, userBID, "10.0.0.0/24")

	tokenA := loginTestUser(t, ctx, userAname)
	tokenB := loginTestUser(t, ctx, userBname)
	_ = loginTestUser(t, ctx, adminName)

	// Generate impersonation token for Admin impersonating User A
	impToken, err := ctx.Auth.CreateImpersonationToken(adminID, userAID, "Debug user config")
	if err != nil {
		t.Fatalf("Failed to create impersonation token: %v", err)
	}

	t.Cleanup(func() {
		// Clean up via superuser
		clearTables(t, superuserDB)
	})

	authMiddleware := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tokenStr := r.Header.Get("Authorization")
			if len(tokenStr) > 7 && tokenStr[:7] == "Bearer " {
				tokenStr = tokenStr[7:]
			}
			claims, err := ctx.Auth.ValidateJWT(tokenStr)
			if err == nil {
				r = r.WithContext(middleware.GetContextWithClaims(r.Context(), claims))
			}
			next.ServeHTTP(w, r)
		})
	}

	buildPipeline := func(handler http.Handler) http.Handler {
		return authMiddleware(
			middleware.ImpersonationGuard()(
				middleware.SetDBSession(db)(
					handler,
				),
			),
		)
	}

	// 1. SERVICES RESOURCE TESTS
	t.Run("Services CRUD Success", func(t *testing.T) {
		body := map[string]interface{}{
			"name":             "Web Server",
			"backend_cidr":     "192.168.10.100/32",
			"protocol":         "TCP",
			"allowed_ports":    []int{80, 443},
			"output_interface": "eth0",
		}
		jsonBody, _ := json.Marshal(body)

		req := httptest.NewRequest("POST", "/api/v1/services?reason=create_service", bytes.NewBuffer(jsonBody))
		req.Header.Set("Authorization", "Bearer "+tokenA)
		rr := httptest.NewRecorder()

		handler := buildPipeline(http.HandlerFunc(ctx.HandleServices))
		handler.ServeHTTP(rr, req)

		if rr.Code != http.StatusCreated {
			t.Fatalf("POST expected 201, got %d: %s", rr.Code, rr.Body.String())
		}
	})

	t.Run("Services Permission Denied", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/api/v1/services", nil)
		req.Header.Set("Authorization", "Bearer "+tokenB)
		rr := httptest.NewRecorder()

		handler := buildPipeline(http.HandlerFunc(ctx.HandleServices))
		handler.ServeHTTP(rr, req)

		if rr.Code != http.StatusOK {
			t.Fatalf("GET expected 200, got %d", rr.Code)
		}

		var services []map[string]interface{}
		json.Unmarshal(rr.Body.Bytes(), &services)
		if len(services) != 0 {
			t.Errorf("User B should see 0 services, but saw %d", len(services))
		}
	})

	t.Run("Services Impersonation Block Mutation", func(t *testing.T) {
		req := httptest.NewRequest("DELETE", "/api/v1/services?id=some-id&reason=delete", nil)
		req.Header.Set("Authorization", "Bearer "+impToken)
		rr := httptest.NewRecorder()

		handler := buildPipeline(http.HandlerFunc(ctx.HandleServices))
		handler.ServeHTTP(rr, req)

		if rr.Code != http.StatusForbidden {
			t.Errorf("Expected 403 Forbidden for mutation during impersonation, got %d", rr.Code)
		}
	})

	// 2. RULES RESOURCE TESTS
	t.Run("Rules CRUD Success", func(t *testing.T) {
		body := map[string]interface{}{
			"priority": 100,
			"protocol": 6,
			"dst_cidr": "192.168.10.200/32",
			"action":   0, // Drop
		}
		jsonBody, _ := json.Marshal(body)

		req := httptest.NewRequest("POST", "/api/v1/rules?reason=block_attacker", bytes.NewBuffer(jsonBody))
		req.Header.Set("Authorization", "Bearer "+tokenA)
		rr := httptest.NewRecorder()

		handler := buildPipeline(http.HandlerFunc(ctx.HandleRules))
		handler.ServeHTTP(rr, req)

		if rr.Code != http.StatusCreated {
			t.Fatalf("POST rule expected 201, got %d: %s", rr.Code, rr.Body.String())
		}
	})

	t.Run("Rules Permission Denied", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/api/v1/rules", nil)
		req.Header.Set("Authorization", "Bearer "+tokenB)
		rr := httptest.NewRecorder()

		handler := buildPipeline(http.HandlerFunc(ctx.HandleRules))
		handler.ServeHTTP(rr, req)

		if rr.Code != http.StatusOK {
			t.Fatalf("GET expected 200, got %d", rr.Code)
		}

		var rules []map[string]interface{}
		json.Unmarshal(rr.Body.Bytes(), &rules)
		if len(rules) != 0 {
			t.Errorf("User B should see 0 rules, but saw %d", len(rules))
		}
	})

	t.Run("Rules Impersonation Block Mutation", func(t *testing.T) {
		req := httptest.NewRequest("POST", "/api/v1/rules?reason=add", nil)
		req.Header.Set("Authorization", "Bearer "+impToken)
		rr := httptest.NewRecorder()

		handler := buildPipeline(http.HandlerFunc(ctx.HandleRules))
		handler.ServeHTTP(rr, req)

		if rr.Code != http.StatusForbidden {
			t.Errorf("Expected 403 Forbidden for mutation during impersonation, got %d", rr.Code)
		}
	})

	// 3. WHITELIST RESOURCE TESTS
	t.Run("Whitelist CRUD Success", func(t *testing.T) {
		body := map[string]interface{}{
			"cidr": "192.168.10.50/32",
		}
		jsonBody, _ := json.Marshal(body)

		req := httptest.NewRequest("POST", "/api/v1/whitelist?reason=allow_dns", bytes.NewBuffer(jsonBody))
		req.Header.Set("Authorization", "Bearer "+tokenA)
		rr := httptest.NewRecorder()

		handler := buildPipeline(http.HandlerFunc(ctx.HandleWhitelist))
		handler.ServeHTTP(rr, req)

		if rr.Code != http.StatusCreated {
			t.Fatalf("POST whitelist expected 201, got %d: %s", rr.Code, rr.Body.String())
		}
	})

	t.Run("Whitelist Permission Denied", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/api/v1/whitelist", nil)
		req.Header.Set("Authorization", "Bearer "+tokenB)
		rr := httptest.NewRecorder()

		handler := buildPipeline(http.HandlerFunc(ctx.HandleWhitelist))
		handler.ServeHTTP(rr, req)

		if rr.Code != http.StatusOK {
			t.Fatalf("GET expected 200, got %d", rr.Code)
		}

		var whitelist []map[string]interface{}
		json.Unmarshal(rr.Body.Bytes(), &whitelist)
		if len(whitelist) != 0 {
			t.Errorf("User B should see 0 whitelist entries, but saw %d", len(whitelist))
		}
	})

	t.Run("Whitelist Impersonation Block Mutation", func(t *testing.T) {
		req := httptest.NewRequest("POST", "/api/v1/whitelist?reason=add", nil)
		req.Header.Set("Authorization", "Bearer "+impToken)
		rr := httptest.NewRecorder()

		handler := buildPipeline(http.HandlerFunc(ctx.HandleWhitelist))
		handler.ServeHTTP(rr, req)

		if rr.Code != http.StatusForbidden {
			t.Errorf("Expected 403 Forbidden for mutation during impersonation, got %d", rr.Code)
		}
	})

	// 4. BLACKLIST RESOURCE TESTS
	t.Run("Blacklist CRUD Success", func(t *testing.T) {
		body := map[string]interface{}{
			"cidr":        "192.168.10.150/32",
			"source_type": 1, // Manual
		}
		jsonBody, _ := json.Marshal(body)

		req := httptest.NewRequest("POST", "/api/v1/blacklist?reason=block_attacker", bytes.NewBuffer(jsonBody))
		req.Header.Set("Authorization", "Bearer "+tokenA)
		rr := httptest.NewRecorder()

		handler := buildPipeline(http.HandlerFunc(ctx.HandleBlacklist))
		handler.ServeHTTP(rr, req)

		if rr.Code != http.StatusCreated {
			t.Fatalf("POST blacklist expected 201, got %d: %s", rr.Code, rr.Body.String())
		}
	})

	t.Run("Blacklist Permission Denied", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/api/v1/blacklist", nil)
		req.Header.Set("Authorization", "Bearer "+tokenB)
		rr := httptest.NewRecorder()

		handler := buildPipeline(http.HandlerFunc(ctx.HandleBlacklist))
		handler.ServeHTTP(rr, req)

		if rr.Code != http.StatusOK {
			t.Fatalf("GET expected 200, got %d", rr.Code)
		}

		var blacklist []map[string]interface{}
		json.Unmarshal(rr.Body.Bytes(), &blacklist)
		if len(blacklist) != 0 {
			t.Errorf("User B should see 0 blacklist entries, but saw %d", len(blacklist))
		}
	})

	t.Run("Blacklist Impersonation Block Mutation", func(t *testing.T) {
		req := httptest.NewRequest("POST", "/api/v1/blacklist?reason=add", nil)
		req.Header.Set("Authorization", "Bearer "+impToken)
		rr := httptest.NewRecorder()

		handler := buildPipeline(http.HandlerFunc(ctx.HandleBlacklist))
		handler.ServeHTTP(rr, req)

		if rr.Code != http.StatusForbidden {
			t.Errorf("Expected 403 Forbidden for mutation during impersonation, got %d", rr.Code)
		}
	})
}
