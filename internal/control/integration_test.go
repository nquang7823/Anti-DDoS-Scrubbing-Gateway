package control

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	_ "github.com/lib/pq"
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
	suffix := uuid.New().String()[:8]
	roleName := "test_server_rls_user_" + suffix
	rolePass := "test_server_rls_pass"

	_, _ = superuserDB.Exec("REASSIGN OWNED BY " + roleName + " TO postgres")
	_, _ = superuserDB.Exec("DROP OWNED BY " + roleName)
	_, _ = superuserDB.Exec("DROP ROLE IF EXISTS " + roleName)

	_, err := superuserDB.Exec("CREATE ROLE " + roleName + " WITH LOGIN PASSWORD '" + rolePass + "'")
	if err != nil {
		t.Fatalf("Failed to create test role: %v", err)
	}

	_, err = superuserDB.Exec("GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO " + roleName)
	if err != nil {
		t.Fatalf("Failed to grant table privileges: %v", err)
	}
	_, err = superuserDB.Exec("GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO " + roleName)
	if err != nil {
		t.Fatalf("Failed to grant sequence privileges: %v", err)
	}

	connStr := "postgres://" + roleName + ":" + rolePass + "@localhost:5432/antiddos?sslmode=disable"
	rlsDB, err := sql.Open("postgres", connStr)
	if err != nil {
		t.Fatalf("Failed to connect: %v", err)
	}

	t.Cleanup(func() {
		rlsDB.Close()
		_, _ = superuserDB.Exec("REASSIGN OWNED BY " + roleName + " TO postgres")
		_, _ = superuserDB.Exec("DROP OWNED BY " + roleName)
		_, _ = superuserDB.Exec("DROP ROLE IF EXISTS " + roleName)
	})

	return rlsDB
}

func clearTables(t *testing.T, db *sql.DB) {
	_, _ = db.Exec("DELETE FROM rules")
	_, _ = db.Exec("DELETE FROM whitelist")
	_, _ = db.Exec("DELETE FROM blacklist")
	_, _ = db.Exec("DELETE FROM services")
	_, _ = db.Exec("DELETE FROM tenant_ip_allocations")
	_, _ = db.Exec("DELETE FROM app_users")
	_, _ = db.Exec("DELETE FROM audit_logs")
}

func TestControlCoreIntegration(t *testing.T) {
	superuserDB := getSuperuserDB(t)
	defer superuserDB.Close()

	clearTables(t, superuserDB)

	db := setupRLSDB(t, superuserDB)

	cfg := &Config{
		Addr:      ":28080",
		DBURL:     "postgres://test_server_rls_user:test_server_rls_pass@localhost:5432/antiddos?sslmode=disable",
		JWTSecret: "test_secret_for_integration_tests_12345",
	}
	os.Setenv("ANTIDDOS_ENCRYPTION_KEY", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

	server := NewServer(cfg, db)
	handler := server.httpServer.Handler

	t.Cleanup(func() {
		clearTables(t, superuserDB)
	})

	var token string
	var userID string

	// 1. Test ControlCoreIntegration_HealthAndAuth
	t.Run("ControlCoreIntegration_HealthAndAuth", func(t *testing.T) {
		// Health Check
		req := httptest.NewRequest("GET", "/healthz", nil)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Errorf("Expected status 200, got %d", rr.Code)
		}

		// Register User
		regBody := map[string]string{
			"username": "tenant_integration",
			"password": "password123",
			"role":     "user",
		}
		regJSON, _ := json.Marshal(regBody)
		req = httptest.NewRequest("POST", "/api/v1/auth/register", bytes.NewBuffer(regJSON))
		rr = httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusCreated {
			t.Fatalf("Register expected 201, got %d: %s", rr.Code, rr.Body.String())
		}

		// Login
		loginBody := map[string]string{
			"username": "tenant_integration",
			"password": "password123",
		}
		loginJSON, _ := json.Marshal(loginBody)
		req = httptest.NewRequest("POST", "/api/v1/auth/login", bytes.NewBuffer(loginJSON))
		rr = httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("Login expected 200, got %d: %s", rr.Code, rr.Body.String())
		}

		var resp map[string]string
		json.Unmarshal(rr.Body.Bytes(), &resp)
		token = resp["token"]
		if token == "" {
			t.Fatal("Login returned empty token")
		}

		// Decode token to extract UserID for IP allocation
		claims, err := server.authSvc.ValidateJWT(token)
		if err != nil {
			t.Fatalf("Failed to validate generated token: %v", err)
		}
		userID = claims.UserID.String()

		// Allocate IP block for user
		_, err = superuserDB.Exec("INSERT INTO tenant_ip_allocations (user_id, cidr) VALUES ($1, $2)", userID, "192.168.100.0/24")
		if err != nil {
			t.Fatalf("Failed to allocate IP: %v", err)
		}
	})

	// 2. Test ControlCoreIntegration_ServiceAuditLogTrigger
	t.Run("ControlCoreIntegration_ServiceAuditLogTrigger", func(t *testing.T) {
		if token == "" {
			t.Skip("Skipping because login token is empty")
		}

		// POST Service creation
		srvBody := map[string]interface{}{
			"name":             "DB Cluster",
			"backend_cidr":     "192.168.100.50/32",
			"protocol":         "TCP",
			"allowed_ports":    []int{5432},
			"output_interface": "eth1",
		}
		srvJSON, _ := json.Marshal(srvBody)
		req := httptest.NewRequest("POST", "/api/v1/services?reason=Add+DB+Service", bytes.NewBuffer(srvJSON))
		req.Header.Set("Authorization", "Bearer "+token)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusCreated {
			t.Fatalf("Post service expected 201, got %d: %s", rr.Code, rr.Body.String())
		}

		// Verify that the trigger created a row in the audit_logs table
		var count int
		var action, reason string
		err := superuserDB.QueryRow("SELECT COUNT(*), COALESCE(MAX(action), ''), COALESCE(MAX(reason), '') FROM audit_logs WHERE target_type = 'services'").Scan(&count, &action, &reason)
		if err != nil {
			t.Fatalf("Failed to query audit logs: %v", err)
		}

		if count != 1 {
			t.Errorf("Expected exactly 1 audit log entry, found %d", count)
		}
		if action != "CREATE_SERVICE" {
			t.Errorf("Expected audit action CREATE_SERVICE, got %s", action)
		}
		if reason != "Add DB Service" {
			t.Errorf("Expected audit reason 'Add DB Service', got '%s'", reason)
		}
	})

	// 3. Test ControlCoreIntegration_ImpersonationGuard
	t.Run("ControlCoreIntegration_ImpersonationGuard", func(t *testing.T) {
		if token == "" {
			t.Skip("Skipping because login token is empty")
		}

		// Create Admin account
		_, err := server.authSvc.Register("admin_integration", "adminpass", "admin")
		if err != nil {
			t.Fatalf("Failed to register admin: %v", err)
		}
		adminToken, err := server.authSvc.Login("admin_integration", "adminpass")
		if err != nil {
			t.Fatalf("Failed to login admin: %v", err)
		}

		claims, _ := server.authSvc.ValidateJWT(adminToken)
		adminID := claims.UserID

		// Admin creates impersonation token for user
		targetUID := uuid.MustParse(userID)
		impToken, err := server.authSvc.CreateImpersonationToken(adminID, targetUID, "Support troubleshooting")
		if err != nil {
			t.Fatalf("Failed to create impersonation token: %v", err)
		}

		// Verify read (GET) works under impersonation
		req := httptest.NewRequest("GET", "/api/v1/services", nil)
		req.Header.Set("Authorization", "Bearer "+impToken)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Errorf("GET services during impersonation expected 200, got %d", rr.Code)
		}

		// Verify write (DELETE) is BLOCKED by ImpersonationGuard
		req = httptest.NewRequest("DELETE", "/api/v1/services?id=some-id&reason=delete", nil)
		req.Header.Set("Authorization", "Bearer "+impToken)
		rr = httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Errorf("DELETE service during impersonation expected 403 Forbidden, got %d", rr.Code)
		}
	})
}

func TestDashboardAPIIntegration(t *testing.T) {
	superuserDB := getSuperuserDB(t)
	defer superuserDB.Close()

	db := setupRLSDB(t, superuserDB)
	cfg := &Config{
		Addr:      ":28080",
		DBURL:     "postgres://test_server_rls_user:test_server_rls_pass@localhost:5432/antiddos?sslmode=disable",
		JWTSecret: "test_secret_for_integration_tests_12345",
	}

	server := NewServer(cfg, db)
	handler := server.httpServer.Handler

	// 4. Test DashboardAPIIntegration_CORSAndHeaders
	t.Run("DashboardAPIIntegration_CORSAndHeaders", func(t *testing.T) {
		req := httptest.NewRequest("OPTIONS", "/api/v1/services", nil)
		req.Header.Set("Origin", "http://localhost:3000")
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		if rr.Code != http.StatusOK {
			t.Errorf("OPTIONS CORS preflight expected 200, got %d", rr.Code)
		}

		originHeader := rr.Header().Get("Access-Control-Allow-Origin")
		if originHeader != "*" {
			t.Errorf("Expected CORS Access-Control-Allow-Origin '*', got '%s'", originHeader)
		}

		headersHeader := rr.Header().Get("Access-Control-Allow-Headers")
		if !strings.Contains(headersHeader, "X-Audit-Reason") {
			t.Errorf("Expected CORS Headers to allow 'X-Audit-Reason', got '%s'", headersHeader)
		}
	})

	// 5. Test DashboardAPIIntegration_RateLimiter
	t.Run("DashboardAPIIntegration_RateLimiter", func(t *testing.T) {
		// Test that Rate Limiter blocks excessive requests
		// Note that the RateLimiter is configured as RateLimiter(100, 200).
		// We can make 205 requests to verify if it hits the burst limit of 200.
		// To simulate distinct requests quickly, we use the same request instance in a loop.
		rateLimited := false
		for i := 0; i < 210; i++ {
			req := httptest.NewRequest("GET", "/healthz", nil)
			req.RemoteAddr = "1.2.3.4:1234"
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			if rr.Code == http.StatusTooManyRequests {
				rateLimited = true
				break
			}
		}

		if !rateLimited {
			t.Error("Rate Limiter did not trigger. Expected 429 after 200 requests from the same IP.")
		}
	})
}
