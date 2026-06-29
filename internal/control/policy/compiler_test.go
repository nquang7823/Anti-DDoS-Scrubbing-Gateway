package policy

import (
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"os"
	"testing"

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

func generateKeyPair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate key pair: %v", err)
	}
	return pub, priv
}

func TestCompileOutput(t *testing.T) {
	db := getTestDB(t)
	defer db.Close()

	_, priv := generateKeyPair(t)
	c := NewCompiler(db, priv)

	tenantID := uuid.New()
	// Insert tenant to app_users
	_, err := db.Exec("INSERT INTO app_users (id, username, password_hash, role, status) VALUES ($1, $2, $3, $4, $5)",
		tenantID, "tenant_compiler_test_"+tenantID.String()[:8], "hash", "user", "active")
	if err != nil {
		t.Fatalf("Failed to insert user: %v", err)
	}
	t.Cleanup(func() {
		_, _ = db.Exec("DELETE FROM app_users WHERE id = $1", tenantID)
	})

	// Add tenant allocations
	_, err = db.Exec("INSERT INTO tenant_ip_allocations (user_id, cidr) VALUES ($1, $2)", tenantID, "192.168.10.0/24")
	if err != nil {
		t.Fatalf("Failed to allocate IP: %v", err)
	}

	// Insert rules, whitelist, blacklist
	_, err = db.Exec("INSERT INTO whitelist (cidr, owner_user_id) VALUES ($1, $2)", "192.168.10.50/32", tenantID)
	if err != nil {
		t.Fatalf("Failed to insert whitelist: %v", err)
	}
	_, err = db.Exec("INSERT INTO blacklist (cidr, source_type, owner_user_id) VALUES ($1, $2, $3)", "192.168.10.100/32", 1, tenantID)
	if err != nil {
		t.Fatalf("Failed to insert blacklist: %v", err)
	}
	_, err = db.Exec(`
		INSERT INTO rules (priority, enabled, protocol, dst_cidr, action, owner_user_id)
		VALUES ($1, $2, $3, $4, $5, $6)
	`, 10, true, 6, "192.168.10.0/24", 0, tenantID)
	if err != nil {
		t.Fatalf("Failed to insert rule: %v", err)
	}
	_, err = db.Exec("INSERT INTO udp_source_port_blocks (port, owner_user_id) VALUES ($1, $2)", 53, tenantID)
	if err != nil {
		t.Fatalf("Failed to insert udp port block: %v", err)
	}

	snapshot, err := c.Compile(tenantID)
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	if snapshot.Version != 1 {
		t.Errorf("Expected version 1, got %d", snapshot.Version)
	}
	if len(snapshot.Whitelist) != 1 || snapshot.Whitelist[0] != "192.168.10.50/32" {
		t.Errorf("Expected whitelist ['192.168.10.50/32'], got %v", snapshot.Whitelist)
	}
	if len(snapshot.Blacklist) != 1 || snapshot.Blacklist[0].CIDR != "192.168.10.100/32" {
		t.Errorf("Expected blacklist entry for 192.168.10.100/32, got %v", snapshot.Blacklist)
	}
	if len(snapshot.UDPPortBlocks) != 1 || snapshot.UDPPortBlocks[0] != 53 {
		t.Errorf("Expected UDP port blocks [53], got %v", snapshot.UDPPortBlocks)
	}
	if len(snapshot.Rules) != 1 || snapshot.Rules[0].DstCIDR != "192.168.10.0/24" {
		t.Errorf("Expected rule DstCIDR '192.168.10.0/24', got %v", snapshot.Rules)
	}
}

func TestSignVerify(t *testing.T) {
	db := getTestDB(t)
	defer db.Close()

	pub, priv := generateKeyPair(t)
	c := NewCompiler(db, priv)

	snapshot := &PolicySnapshot{
		Version:   1,
		Whitelist: []string{"192.168.1.1/32"},
		Blacklist: []BlacklistEntry{
			{CIDR: "10.0.0.1/32", SourceType: 1},
		},
	}

	err := c.Sign(snapshot)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}

	if snapshot.SHA256 == "" {
		t.Fatal("SHA256 hash not set")
	}
	if snapshot.Signature == "" {
		t.Fatal("Signature not set")
	}

	// Verify signature using crypto/ed25519
	sigBytes, err := hex.DecodeString(snapshot.Signature)
	if err != nil {
		t.Fatalf("Failed to decode signature hex: %v", err)
	}

	hashBytes, err := hex.DecodeString(snapshot.SHA256)
	if err != nil {
		t.Fatalf("Failed to decode hash hex: %v", err)
	}

	if !ed25519.Verify(pub, hashBytes, sigBytes) {
		t.Error("Ed25519 verification failed for signed snapshot hash")
	}
}

func TestConflictResolutionUnresolved(t *testing.T) {
	db := getTestDB(t)
	defer db.Close()

	_, priv := generateKeyPair(t)
	c := NewCompiler(db, priv)

	tenantID := uuid.New()
	_, _ = db.Exec("INSERT INTO app_users (id, username, password_hash, role, status) VALUES ($1, $2, $3, $4, $5)",
		tenantID, "tenant_unres_"+tenantID.String()[:8], "hash", "user", "active")
	t.Cleanup(func() {
		_, _ = db.Exec("DELETE FROM app_users WHERE id = $1", tenantID)
	})

	// Allocate IP block for user to bypass owner trigger constraints
	_, err := db.Exec("INSERT INTO tenant_ip_allocations (user_id, cidr) VALUES ($1, $2)", tenantID, "192.168.1.0/24")
	if err != nil {
		t.Fatalf("Failed to allocate IP: %v", err)
	}

	// Add whitelist and reputation entry
	var wlID uuid.UUID
	err = db.QueryRow("INSERT INTO whitelist (cidr, owner_user_id) VALUES ($1, $2) RETURNING id", "192.168.1.100/32", tenantID).Scan(&wlID)
	if err != nil {
		t.Fatalf("Failed to insert whitelist: %v", err)
	}

	feedID := uuid.New()
	_, err = db.Exec("INSERT INTO feed_sources (id, name, url, schedule, weight, enabled) VALUES ($1, $2, $3, $4, $5, $6)", feedID, "feed_test_"+feedID.String()[:8], "http://test", "0 0 * * *", 1.0, true)
	if err != nil {
		t.Fatalf("Failed to insert feed source: %v", err)
	}
	t.Cleanup(func() {
		_, _ = db.Exec("DELETE FROM feed_sources WHERE id = $1", feedID)
	})

	var repID uuid.UUID
	err = db.QueryRow("INSERT INTO reputation_entries (feed_source_id, cidr) VALUES ($1, $2) RETURNING id", feedID, "192.168.1.100/32").Scan(&repID)
	if err != nil {
		t.Fatalf("Failed to insert reputation entry: %v", err)
	}

	// Insert conflict as 'unresolved'
	_, err = db.Exec("INSERT INTO feed_conflicts (reputation_entry_id, whitelist_id, status) VALUES ($1, $2, $3)", repID, wlID, "unresolved")
	if err != nil {
		t.Fatalf("Failed to insert conflict: %v", err)
	}

	blacklist := []BlacklistEntry{
		{CIDR: "192.168.1.100/32", SourceType: 2}, // from Threat Feed
		{CIDR: "10.0.0.1/32", SourceType: 1},      // Manual, not conflicted
	}

	resolved, err := c.ResolveConflicts(tenantID, blacklist)
	if err != nil {
		t.Fatalf("ResolveConflicts failed: %v", err)
	}

	// Unresolved conflict -> Whitelist wins -> Blacklist entry removed!
	if len(resolved) != 1 || resolved[0].CIDR != "10.0.0.1/32" {
		t.Errorf("Expected only 10.0.0.1/32 in blacklist, got %v", resolved)
	}
}

func TestConflictResolutionBlocked(t *testing.T) {
	db := getTestDB(t)
	defer db.Close()

	_, priv := generateKeyPair(t)
	c := NewCompiler(db, priv)

	tenantID := uuid.New()
	_, _ = db.Exec("INSERT INTO app_users (id, username, password_hash, role, status) VALUES ($1, $2, $3, $4, $5)",
		tenantID, "tenant_blocked_"+tenantID.String()[:8], "hash", "user", "active")
	t.Cleanup(func() {
		_, _ = db.Exec("DELETE FROM app_users WHERE id = $1", tenantID)
	})

	// Allocate IP block for user to bypass owner trigger constraints
	_, err := db.Exec("INSERT INTO tenant_ip_allocations (user_id, cidr) VALUES ($1, $2)", tenantID, "192.168.2.0/24")
	if err != nil {
		t.Fatalf("Failed to allocate IP: %v", err)
	}

	var wlID uuid.UUID
	err = db.QueryRow("INSERT INTO whitelist (cidr, owner_user_id) VALUES ($1, $2) RETURNING id", "192.168.2.100/32", tenantID).Scan(&wlID)
	if err != nil {
		t.Fatalf("Failed to insert whitelist: %v", err)
	}

	feedID := uuid.New()
	_, err = db.Exec("INSERT INTO feed_sources (id, name, url, schedule, weight, enabled) VALUES ($1, $2, $3, $4, $5, $6)", feedID, "feed_test_"+feedID.String()[:8], "http://test", "0 0 * * *", 1.0, true)
	if err != nil {
		t.Fatalf("Failed to insert feed source: %v", err)
	}
	t.Cleanup(func() {
		_, _ = db.Exec("DELETE FROM feed_sources WHERE id = $1", feedID)
	})

	var repID uuid.UUID
	err = db.QueryRow("INSERT INTO reputation_entries (feed_source_id, cidr) VALUES ($1, $2) RETURNING id", feedID, "192.168.2.100/32").Scan(&repID)
	if err != nil {
		t.Fatalf("Failed to insert reputation entry: %v", err)
	}

	// Insert conflict as 'blocked'
	_, err = db.Exec("INSERT INTO feed_conflicts (reputation_entry_id, whitelist_id, status) VALUES ($1, $2, $3)", repID, wlID, "blocked")
	if err != nil {
		t.Fatalf("Failed to insert conflict: %v", err)
	}

	blacklist := []BlacklistEntry{
		{CIDR: "192.168.2.100/32", SourceType: 2}, // Threat Feed
	}

	resolved, err := c.ResolveConflicts(tenantID, blacklist)
	if err != nil {
		t.Fatalf("ResolveConflicts failed: %v", err)
	}

	// Blocked conflict -> Blacklist wins -> Blacklist entry kept!
	if len(resolved) != 1 || resolved[0].CIDR != "192.168.2.100/32" {
		t.Errorf("Expected 192.168.2.100/32 to be kept in blacklist, got %v", resolved)
	}
}

func TestInfraFilter(t *testing.T) {
	db := getTestDB(t)
	defer db.Close()

	_, priv := generateKeyPair(t)
	c := NewCompiler(db, priv)

	blacklist := []BlacklistEntry{
		{CIDR: "8.8.8.8/32", SourceType: 2},    // Infrastructure DNS (to be filtered)
		{CIDR: "127.0.0.1/32", SourceType: 1},  // Localhost (to be filtered)
		{CIDR: "192.168.1.50/32", SourceType: 1}, // Normal user IP (to be kept)
	}

	filtered := c.FilterInfrastructureIPs(blacklist)

	if len(filtered) != 1 || filtered[0].CIDR != "192.168.1.50/32" {
		t.Errorf("Expected only 192.168.1.50/32 in filtered list, got %v", filtered)
	}
}
