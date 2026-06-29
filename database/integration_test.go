package database

import (
	"database/sql"
	"os"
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
		t.Fatalf("Failed to connect to database: %v", err)
	}

	if err := db.Ping(); err != nil {
		t.Fatalf("Database unreachable: %v", err)
	}

	return db
}

func setupRLSDB(t *testing.T, superuserDB *sql.DB) *sql.DB {
	// Clean up role dependencies and drop it
	_, _ = superuserDB.Exec("REASSIGN OWNED BY test_rls_user TO postgres")
	_, _ = superuserDB.Exec("DROP OWNED BY test_rls_user")
	_, _ = superuserDB.Exec("DROP ROLE IF EXISTS test_rls_user")

	// Create test role
	_, err := superuserDB.Exec("CREATE ROLE test_rls_user WITH LOGIN PASSWORD 'test_rls_pass'")
	if err != nil {
		t.Fatalf("Failed to create test role: %v", err)
	}

	_, err = superuserDB.Exec("GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO test_rls_user")
	if err != nil {
		t.Fatalf("Failed to grant privileges to test role: %v", err)
	}
	_, err = superuserDB.Exec("GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO test_rls_user")
	if err != nil {
		t.Fatalf("Failed to grant sequence privileges: %v", err)
	}

	connStr := "postgres://test_rls_user:test_rls_pass@localhost:5432/antiddos?sslmode=disable"
	rlsDB, err := sql.Open("postgres", connStr)
	if err != nil {
		t.Fatalf("Failed to connect as test role: %v", err)
	}

	t.Cleanup(func() {
		rlsDB.Close()
		_, _ = superuserDB.Exec("REASSIGN OWNED BY test_rls_user TO postgres")
		_, _ = superuserDB.Exec("DROP OWNED BY test_rls_user")
		_, _ = superuserDB.Exec("DROP ROLE IF EXISTS test_rls_user")
	})

	return rlsDB
}

// helper function to create a tenant user
func createTestUser(t *testing.T, tx *sql.Tx, username, role string) uuid.UUID {
	var id uuid.UUID
	err := tx.QueryRow(
		"INSERT INTO app_users (username, password_hash, role, status) VALUES ($1, $2, $3, $4) RETURNING id",
		username, "hash", role, "active",
	).Scan(&id)
	if err != nil {
		t.Fatalf("Failed to create test user: %v", err)
	}
	return id
}

// helper function to allocate CIDR to user
func allocateIP(t *testing.T, tx *sql.Tx, userID uuid.UUID, cidr string) {
	_, err := tx.Exec(
		"INSERT INTO tenant_ip_allocations (user_id, cidr) VALUES ($1, $2)",
		userID, cidr,
	)
	if err != nil {
		t.Fatalf("Failed to allocate IP to user: %v", err)
	}
}

// helper to set db session parameters
func setSessionContext(t *testing.T, tx *sql.Tx, actorID uuid.UUID, reason string) {
	_, err := tx.Exec("SELECT set_config('app.current_actor_id', $1, true)", actorID.String())
	if err != nil {
		t.Fatalf("Failed to set app.current_actor_id: %v", err)
	}
	_, err = tx.Exec("SELECT set_config('app.current_reason', $1, true)", reason)
	if err != nil {
		t.Fatalf("Failed to set app.current_reason: %v", err)
	}
}

func TestDatabaseSchemaSuite(t *testing.T) {
	superuserDB := getSuperuserDB(t)
	defer superuserDB.Close()

	// Clear tables to start with a pristine database state
	_, _ = superuserDB.Exec("DELETE FROM rules")
	_, _ = superuserDB.Exec("DELETE FROM whitelist")
	_, _ = superuserDB.Exec("DELETE FROM blacklist")
	_, _ = superuserDB.Exec("DELETE FROM services")
	_, _ = superuserDB.Exec("DELETE FROM tenant_ip_allocations")
	_, _ = superuserDB.Exec("DELETE FROM app_users")
	_, _ = superuserDB.Exec("DELETE FROM audit_logs")

	// Create and get the non-superuser DB for testing RLS
	db := setupRLSDB(t, superuserDB)

	// 1. RLS tests
	t.Run("RLS - User Isolation on Services", func(t *testing.T) {
		tx, err := db.Begin()
		if err != nil {
			t.Fatalf("Failed to begin transaction: %v", err)
		}
		defer tx.Rollback()

		userA := createTestUser(t, tx, "usera_rls", "user")
		userB := createTestUser(t, tx, "userb_rls", "user")

		allocateIP(t, tx, userA, "192.168.1.0/24")
		allocateIP(t, tx, userB, "10.0.0.0/24")

		// Create service for userA (Context userA)
		setSessionContext(t, tx, userA, "create service A")
		_, err = tx.Exec(`
			INSERT INTO services (name, backend_cidr, protocol, allowed_ports, output_interface, owner_user_id)
			VALUES ('ServiceA', '192.168.1.10/32', 'TCP', '{80,443}', 'eth0', $1)
		`, userA)
		if err != nil {
			t.Fatalf("Failed to insert service for user A: %v", err)
		}

		// Create service for userB (Context userB)
		setSessionContext(t, tx, userB, "create service B")
		_, err = tx.Exec(`
			INSERT INTO services (name, backend_cidr, protocol, allowed_ports, output_interface, owner_user_id)
			VALUES ('ServiceB', '10.0.0.50/32', 'TCP', '{80}', 'eth0', $1)
		`, userB)
		if err != nil {
			t.Fatalf("Failed to insert service for user B: %v", err)
		}

		// Case 1: User A queries services
		setSessionContext(t, tx, userA, "query service")
		rows, err := tx.Query("SELECT name FROM services")
		if err != nil {
			t.Fatalf("Query failed: %v", err)
		}
		names := []string{}
		for rows.Next() {
			var name string
			rows.Scan(&name)
			names = append(names, name)
		}
		rows.Close()

		if len(names) != 1 || names[0] != "ServiceA" {
			t.Errorf("User A should only see ServiceA, got: %v", names)
		}

		// Case 2: User B queries services
		setSessionContext(t, tx, userB, "query service")
		rows, err = tx.Query("SELECT name FROM services")
		if err != nil {
			t.Fatalf("Query failed: %v", err)
		}
		names = []string{}
		for rows.Next() {
			var name string
			rows.Scan(&name)
			names = append(names, name)
		}
		rows.Close()

		if len(names) != 1 || names[0] != "ServiceB" {
			t.Errorf("User B should only see ServiceB, got: %v", names)
		}
	})

	t.Run("RLS - User Isolation on Rules", func(t *testing.T) {
		tx, err := db.Begin()
		if err != nil {
			t.Fatalf("Failed to begin transaction: %v", err)
		}
		defer tx.Rollback()

		userA := createTestUser(t, tx, "usera_rules_rls", "user")
		userB := createTestUser(t, tx, "userb_rules_rls", "user")

		allocateIP(t, tx, userA, "192.168.1.0/24")
		allocateIP(t, tx, userB, "10.0.0.0/24")

		// Insert Rule for userA (Context userA)
		setSessionContext(t, tx, userA, "create rule A")
		_, err = tx.Exec(`
			INSERT INTO rules (priority, protocol, dst_cidr, action, owner_user_id)
			VALUES (10, 6, '192.168.1.100/32', 0, $1)
		`, userA)
		if err != nil {
			t.Fatalf("Failed to insert rule for User A: %v", err)
		}

		// Insert Rule for userB (Context userB)
		setSessionContext(t, tx, userB, "create rule B")
		_, err = tx.Exec(`
			INSERT INTO rules (priority, protocol, dst_cidr, action, owner_user_id)
			VALUES (20, 17, '10.0.0.100/32', 0, $1)
		`, userB)
		if err != nil {
			t.Fatalf("Failed to insert rule for User B: %v", err)
		}

		// Case 1: User A queries rules
		setSessionContext(t, tx, userA, "query rules")
		var countA int
		err = tx.QueryRow("SELECT COUNT(*) FROM rules").Scan(&countA)
		if err != nil {
			t.Fatalf("Query failed: %v", err)
		}
		if countA != 1 {
			t.Errorf("User A should see exactly 1 rule, got %d", countA)
		}

		// Case 2: User B queries rules
		setSessionContext(t, tx, userB, "query rules")
		var countB int
		err = tx.QueryRow("SELECT COUNT(*) FROM rules").Scan(&countB)
		if err != nil {
			t.Fatalf("Query failed: %v", err)
		}
		if countB != 1 {
			t.Errorf("User B should see exactly 1 rule, got %d", countB)
		}
	})

	t.Run("RLS - User Isolation on Whitelist", func(t *testing.T) {
		tx, err := db.Begin()
		if err != nil {
			t.Fatalf("Failed to begin transaction: %v", err)
		}
		defer tx.Rollback()

		userA := createTestUser(t, tx, "usera_wl_rls", "user")
		userB := createTestUser(t, tx, "userb_wl_rls", "user")

		allocateIP(t, tx, userA, "192.168.1.0/24")
		allocateIP(t, tx, userB, "10.0.0.0/24")

		// Insert Whitelist for User A (Context userA)
		setSessionContext(t, tx, userA, "create whitelist A")
		_, err = tx.Exec(`
			INSERT INTO whitelist (cidr, owner_user_id)
			VALUES ('192.168.1.50/32', $1)
		`, userA)
		if err != nil {
			t.Fatalf("Failed to insert whitelist for User A: %v", err)
		}

		// Insert Whitelist for User B (Context userB)
		setSessionContext(t, tx, userB, "create whitelist B")
		_, err = tx.Exec(`
			INSERT INTO whitelist (cidr, owner_user_id)
			VALUES ('10.0.0.50/32', $1)
		`, userB)
		if err != nil {
			t.Fatalf("Failed to insert whitelist for User B: %v", err)
		}

		// Case 1: User A queries whitelist
		setSessionContext(t, tx, userA, "query whitelist")
		var countA int
		err = tx.QueryRow("SELECT COUNT(*) FROM whitelist").Scan(&countA)
		if err != nil {
			t.Fatalf("Query failed: %v", err)
		}
		if countA != 1 {
			t.Errorf("User A should see exactly 1 whitelist, got %d", countA)
		}

		// Case 2: User B queries whitelist
		setSessionContext(t, tx, userB, "query whitelist")
		var countB int
		err = tx.QueryRow("SELECT COUNT(*) FROM whitelist").Scan(&countB)
		if err != nil {
			t.Fatalf("Query failed: %v", err)
		}
		if countB != 1 {
			t.Errorf("User B should see exactly 1 whitelist, got %d", countB)
		}
	})

	t.Run("RLS - Admin Bypass Isolation", func(t *testing.T) {
		tx, err := db.Begin()
		if err != nil {
			t.Fatalf("Failed to begin transaction: %v", err)
		}
		defer tx.Rollback()

		userA := createTestUser(t, tx, "usera_admin_rls", "user")
		userB := createTestUser(t, tx, "userb_admin_rls", "user")
		adminUser := createTestUser(t, tx, "admin_rls", "admin")

		allocateIP(t, tx, userA, "192.168.1.0/24")
		allocateIP(t, tx, userB, "10.0.0.0/24")

		// Create service for userA (Context userA)
		setSessionContext(t, tx, userA, "create service A")
		_, err = tx.Exec(`
			INSERT INTO services (name, backend_cidr, protocol, allowed_ports, output_interface, owner_user_id)
			VALUES ('ServiceA', '192.168.1.10/32', 'TCP', '{80}', 'eth0', $1)
		`, userA)
		if err != nil {
			t.Fatalf("Failed: %v", err)
		}

		// Create service for userB (Context userB)
		setSessionContext(t, tx, userB, "create service B")
		_, err = tx.Exec(`
			INSERT INTO services (name, backend_cidr, protocol, allowed_ports, output_interface, owner_user_id)
			VALUES ('ServiceB', '10.0.0.50/32', 'TCP', '{80}', 'eth0', $1)
		`, userB)
		if err != nil {
			t.Fatalf("Failed: %v", err)
		}

		// Case: Admin queries services
		setSessionContext(t, tx, adminUser, "admin view all")
		var total int
		err = tx.QueryRow("SELECT COUNT(*) FROM services").Scan(&total)
		if err != nil {
			t.Fatalf("Query failed: %v", err)
		}

		if total != 2 {
			t.Errorf("Admin should bypass RLS and see all 2 services, got: %d", total)
		}
	})

	// 2. IP Ownership trigger tests
	t.Run("IP Ownership - Valid IP Allocation", func(t *testing.T) {
		tx, err := db.Begin()
		if err != nil {
			t.Fatalf("Failed to begin transaction: %v", err)
		}
		defer tx.Rollback()

		user := createTestUser(t, tx, "user_valid_ip", "user")
		allocateIP(t, tx, user, "172.16.0.0/12")

		// Valid service CIDR inside allocated range (Context user)
		setSessionContext(t, tx, user, "create service")
		_, err = tx.Exec(`
			INSERT INTO services (name, backend_cidr, protocol, allowed_ports, output_interface, owner_user_id)
			VALUES ('ServiceValid', '172.16.100.5/32', 'ANY', '{0}', 'eth1', $1)
		`, user)
		if err != nil {
			t.Errorf("Expected insertion to succeed for allocated IP range, but failed: %v", err)
		}
	})

	t.Run("IP Ownership - Invalid IP Allocation", func(t *testing.T) {
		tx, err := db.Begin()
		if err != nil {
			t.Fatalf("Failed to begin transaction: %v", err)
		}
		defer tx.Rollback()

		user := createTestUser(t, tx, "user_invalid_ip", "user")
		allocateIP(t, tx, user, "172.16.0.0/12")

		// Invalid service CIDR OUTSIDE allocated range (Context user)
		setSessionContext(t, tx, user, "create service")
		_, err = tx.Exec(`
			INSERT INTO services (name, backend_cidr, protocol, allowed_ports, output_interface, owner_user_id)
			VALUES ('ServiceInvalid', '192.168.1.1/32', 'ANY', '{0}', 'eth1', $1)
		`, user)
		if err == nil {
			t.Errorf("Expected insertion to fail with exception since IP is not owned by user")
		}
	})

	t.Run("IP Ownership - Rules Validation", func(t *testing.T) {
		tx, err := db.Begin()
		if err != nil {
			t.Fatalf("Failed to begin transaction: %v", err)
		}
		defer tx.Rollback()

		user := createTestUser(t, tx, "user_rules_ip", "user")
		allocateIP(t, tx, user, "192.168.1.0/24")

		// Case 1: Valid dst_cidr inside allocated range
		setSessionContext(t, tx, user, "create rule valid")
		_, err = tx.Exec(`
			INSERT INTO rules (priority, protocol, dst_cidr, action, owner_user_id)
			VALUES (10, 6, '192.168.1.100/32', 0, $1)
		`, user)
		if err != nil {
			t.Errorf("Expected rule insertion inside range to succeed, got: %v", err)
		}

		// Case 2: Invalid dst_cidr outside allocated range
		_, err = tx.Exec(`
			INSERT INTO rules (priority, protocol, dst_cidr, action, owner_user_id)
			VALUES (20, 6, '10.0.0.100/32', 0, $1)
		`, user)
		if err == nil {
			t.Errorf("Expected rule insertion outside range to fail with exception")
		}
	})

	t.Run("IP Ownership - Global Blacklist Bypass", func(t *testing.T) {
		tx, err := db.Begin()
		if err != nil {
			t.Fatalf("Failed to begin transaction: %v", err)
		}
		defer tx.Rollback()

		// Blacklist with owner_user_id = NULL (global blacklist) bypasses check
		_, err = tx.Exec(`
			INSERT INTO blacklist (cidr, source_type, description, owner_user_id)
			VALUES ('8.8.8.8/32', 1, 'Block dns', NULL)
		`)
		if err != nil {
			t.Errorf("Global blacklist insertion should bypass check, but failed: %v", err)
		}
	})

	// 3. Audit Trail trigger tests
	t.Run("Audit Trail - Create Service", func(t *testing.T) {
		tx, err := db.Begin()
		if err != nil {
			t.Fatalf("Failed to begin transaction: %v", err)
		}
		defer tx.Rollback()

		user := createTestUser(t, tx, "user_audit_c", "user")
		allocateIP(t, tx, user, "192.168.1.0/24")

		setSessionContext(t, tx, user, "Reason: Init service")

		var serviceID uuid.UUID
		err = tx.QueryRow(`
			INSERT INTO services (name, backend_cidr, protocol, allowed_ports, output_interface, owner_user_id)
			VALUES ('AuditSvc', '192.168.1.50/32', 'TCP', '{80}', 'eth0', $1) RETURNING id
		`, user).Scan(&serviceID)
		if err != nil {
			t.Fatalf("Insert failed: %v", err)
		}

		var count int
		var action string
		var reason sql.NullString
		err = tx.QueryRow("SELECT COUNT(*), action, reason FROM audit_logs WHERE target_id = $1 GROUP BY action, reason", serviceID).Scan(&count, &action, &reason)
		if err != nil {
			t.Fatalf("Failed to query audit logs: %v", err)
		}

		if count != 1 {
			t.Errorf("Expected 1 audit trail row, got %d", count)
		}
		if action != "CREATE_SERVICE" {
			t.Errorf("Expected action CREATE_SERVICE, got %s", action)
		}
		if !reason.Valid || reason.String != "Reason: Init service" {
			t.Errorf("Expected custom reason, got: %s", reason.String)
		}
	})

	t.Run("Audit Trail - Update Service", func(t *testing.T) {
		tx, err := db.Begin()
		if err != nil {
			t.Fatalf("Failed to begin transaction: %v", err)
		}
		defer tx.Rollback()

		user := createTestUser(t, tx, "user_audit_u", "user")
		allocateIP(t, tx, user, "192.168.1.0/24")

		setSessionContext(t, tx, user, "Init")
		var serviceID uuid.UUID
		err = tx.QueryRow(`
			INSERT INTO services (name, backend_cidr, protocol, allowed_ports, output_interface, owner_user_id)
			VALUES ('AuditSvc2', '192.168.1.50/32', 'TCP', '{80}', 'eth0', $1) RETURNING id
		`, user).Scan(&serviceID)
		if err != nil {
			t.Fatalf("Insert failed: %v", err)
		}

		setSessionContext(t, tx, user, "Reason: Modify name")
		_, err = tx.Exec("UPDATE services SET name = 'AuditSvc2_Updated' WHERE id = $1", serviceID)
		if err != nil {
			t.Fatalf("Update failed: %v", err)
		}

		var action string
		var reason sql.NullString
		err = tx.QueryRow("SELECT action, reason FROM audit_logs WHERE target_id = $1 AND action = 'UPDATE_SERVICE'", serviceID).Scan(&action, &reason)
		if err != nil {
			t.Fatalf("Failed to query audit log: %v", err)
		}

		if action != "UPDATE_SERVICE" {
			t.Errorf("Expected action UPDATE_SERVICE, got %s", action)
		}
		if !reason.Valid || reason.String != "Reason: Modify name" {
			t.Errorf("Expected custom reason, got: %s", reason.String)
		}
	})

	t.Run("Audit Trail - Delete Service", func(t *testing.T) {
		tx, err := db.Begin()
		if err != nil {
			t.Fatalf("Failed to begin transaction: %v", err)
		}
		defer tx.Rollback()

		user := createTestUser(t, tx, "user_audit_d", "user")
		allocateIP(t, tx, user, "192.168.1.0/24")

		setSessionContext(t, tx, user, "Init")
		var serviceID uuid.UUID
		err = tx.QueryRow(`
			INSERT INTO services (name, backend_cidr, protocol, allowed_ports, output_interface, owner_user_id)
			VALUES ('AuditSvc3', '192.168.1.50/32', 'TCP', '{80}', 'eth0', $1) RETURNING id
		`, user).Scan(&serviceID)
		if err != nil {
			t.Fatalf("Insert failed: %v", err)
		}

		setSessionContext(t, tx, user, "Reason: Terminate service")
		_, err = tx.Exec("DELETE FROM services WHERE id = $1", serviceID)
		if err != nil {
			t.Fatalf("Delete failed: %v", err)
		}

		var action string
		var reason sql.NullString
		err = tx.QueryRow("SELECT action, reason FROM audit_logs WHERE target_id = $1 AND action = 'DELETE_SERVICE'", serviceID).Scan(&action, &reason)
		if err != nil {
			t.Fatalf("Failed to query audit log: %v", err)
		}

		if action != "DELETE_SERVICE" {
			t.Errorf("Expected action DELETE_SERVICE, got %s", action)
		}
		if !reason.Valid || reason.String != "Reason: Terminate service" {
			t.Errorf("Expected custom reason, got: %s", reason.String)
		}
	})
}
