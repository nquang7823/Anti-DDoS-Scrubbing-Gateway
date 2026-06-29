package policy

import (
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"

	"github.com/google/uuid"
)

var InfrastructureIPs = map[string]bool{
	"127.0.0.1/32": true,
	"::1/128":      true,
	"10.0.0.1/32":  true,
	"10.0.0.2/32":  true,
	"1.1.1.1/32":   true,
	"8.8.8.8/32":   true,
}

type BlacklistEntry struct {
	CIDR       string `json:"cidr"`
	SourceType int    `json:"source_type"` // 1=Manual, 2=ThreatFeed
	ExpiryTime int64  `json:"expiry_time"` // nanoseconds, 0=permanent
}

type RuleEntry struct {
	Priority        int    `json:"priority"`
	Protocol        int    `json:"protocol"`
	SrcCIDR         string `json:"src_cidr"`
	DstCIDR         string `json:"dst_cidr"`
	SrcPortMin      int    `json:"src_port_min"`
	SrcPortMax      int    `json:"src_port_max"`
	DstPortMin      int    `json:"dst_port_min"`
	DstPortMax      int    `json:"dst_port_max"`
	TCPFlagsMask    int    `json:"tcp_flags_mask"`
	TCPFlagsMatch   int    `json:"tcp_flags_match"`
	RateLimitPPS    int    `json:"rate_limit_pps"`
	RateLimitBPS    int64  `json:"rate_limit_bps"`
	Action          int    `json:"action"` // 0=Drop, 1=Accept, 2=Redirect
	RedirectIfindex int    `json:"redirect_ifindex"`
	DestMAC         string `json:"dest_mac"`
}

type PolicySnapshot struct {
	Version       int              `json:"version"`
	SHA256        string           `json:"sha256"`
	Signature     string           `json:"signature"` // Ed25519 hex
	Whitelist     []string         `json:"whitelist"` // CIDRs
	Blacklist     []BlacklistEntry `json:"blacklist"`
	UDPPortBlocks []uint16         `json:"udp_port_blocks"`
	Rules         []RuleEntry      `json:"rules"`
}

type Compiler struct {
	db         *sql.DB
	privateKey ed25519.PrivateKey
}

func NewCompiler(db *sql.DB, privateKey ed25519.PrivateKey) *Compiler {
	return &Compiler{
		db:         db,
		privateKey: privateKey,
	}
}

func (c *Compiler) Compile(ownerUserID uuid.UUID) (*PolicySnapshot, error) {
	// 1. Get next policy version
	var version int
	err := c.db.QueryRow("SELECT COALESCE(MAX(version), 0) + 1 FROM policy_snapshots WHERE owner_user_id = $1", ownerUserID).Scan(&version)
	if err != nil {
		version = 1
	}

	// 2. Query whitelist
	rows, err := c.db.Query("SELECT cidr::text FROM whitelist WHERE owner_user_id = $1", ownerUserID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var whitelist []string
	for rows.Next() {
		var cidr string
		if err := rows.Scan(&cidr); err != nil {
			return nil, err
		}
		whitelist = append(whitelist, cidr)
	}

	// 3. Query blacklist
	rows2, err := c.db.Query(`
		SELECT cidr::text, source_type, expiry_time 
		FROM blacklist 
		WHERE (owner_user_id = $1 OR owner_user_id IS NULL) 
		  AND (expiry_time IS NULL OR expiry_time > NOW())
	`, ownerUserID)
	if err != nil {
		return nil, err
	}
	defer rows2.Close()
	var blacklist []BlacklistEntry
	for rows2.Next() {
		var cidr string
		var srcType int
		var expiry sql.NullTime
		if err := rows2.Scan(&cidr, &srcType, &expiry); err != nil {
			return nil, err
		}
		var expNano int64 = 0
		if expiry.Valid {
			expNano = expiry.Time.UnixNano()
		}
		blacklist = append(blacklist, BlacklistEntry{
			CIDR:       cidr,
			SourceType: srcType,
			ExpiryTime: expNano,
		})
	}

	// 4. Query rules
	rows3, err := c.db.Query(`
		SELECT priority, protocol, COALESCE(src_cidr::text, ''), COALESCE(dst_cidr::text, ''), 
		       src_port_min, src_port_max, dst_port_min, dst_port_max, 
		       tcp_flags_mask, tcp_flags_match, rate_limit_pps, rate_limit_bps, 
		       action, COALESCE(redirect_ifindex, 0), COALESCE(dest_mac::text, '') 
		FROM rules 
		WHERE owner_user_id = $1 AND enabled = true 
		ORDER BY priority ASC
	`, ownerUserID)
	if err != nil {
		return nil, err
	}
	defer rows3.Close()
	var rules []RuleEntry
	for rows3.Next() {
		var r RuleEntry
		err := rows3.Scan(
			&r.Priority, &r.Protocol, &r.SrcCIDR, &r.DstCIDR,
			&r.SrcPortMin, &r.SrcPortMax, &r.DstPortMin, &r.DstPortMax,
			&r.TCPFlagsMask, &r.TCPFlagsMatch, &r.RateLimitPPS, &r.RateLimitBPS,
			&r.Action, &r.RedirectIfindex, &r.DestMAC,
		)
		if err != nil {
			return nil, err
		}
		rules = append(rules, r)
	}

	// 5. Query UDP Port blocks
	rows4, err := c.db.Query("SELECT port FROM udp_source_port_blocks WHERE owner_user_id = $1", ownerUserID)
	if err != nil {
		return nil, err
	}
	defer rows4.Close()
	var udpPorts []uint16
	for rows4.Next() {
		var port uint16
		if err := rows4.Scan(&port); err != nil {
			return nil, err
		}
		udpPorts = append(udpPorts, port)
	}

	// 6. Resolve conflicts
	resolvedBlacklist, err := c.ResolveConflicts(ownerUserID, blacklist)
	if err != nil {
		return nil, err
	}

	// 7. Filter infrastructure IPs
	filteredBlacklist := c.FilterInfrastructureIPs(resolvedBlacklist)

	snapshot := &PolicySnapshot{
		Version:       version,
		Whitelist:     whitelist,
		Blacklist:     filteredBlacklist,
		UDPPortBlocks: udpPorts,
		Rules:         rules,
	}

	// 8. Sign snapshot
	if err := c.Sign(snapshot); err != nil {
		return nil, err
	}

	return snapshot, nil
}

func (c *Compiler) ResolveConflicts(ownerUserID uuid.UUID, blacklist []BlacklistEntry) ([]BlacklistEntry, error) {
	// Query user whitelist CIDRs
	rows, err := c.db.Query("SELECT cidr::text FROM whitelist WHERE owner_user_id = $1", ownerUserID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	whitelistSet := make(map[string]bool)
	for rows.Next() {
		var cidr string
		if err := rows.Scan(&cidr); err != nil {
			return nil, err
		}
		whitelistSet[cidr] = true
	}

	// Query feed conflicts for the tenant's whitelist
	rowsConflicts, err := c.db.Query(`
		SELECT rc.cidr::text, fc.status 
		FROM feed_conflicts fc
		JOIN reputation_entries rc ON fc.reputation_entry_id = rc.id
		JOIN whitelist w ON fc.whitelist_id = w.id
		WHERE w.owner_user_id = $1
	`, ownerUserID)
	if err != nil {
		return nil, err
	}
	defer rowsConflicts.Close()

	conflictStatusMap := make(map[string]string)
	for rowsConflicts.Next() {
		var cidr, status string
		if err := rowsConflicts.Scan(&cidr, &status); err != nil {
			return nil, err
		}
		conflictStatusMap[cidr] = status
	}

	var resolved []BlacklistEntry
	for _, entry := range blacklist {
		if whitelistSet[entry.CIDR] {
			status, conflicted := conflictStatusMap[entry.CIDR]
			if conflicted && status == "blocked" {
				// Blocked conflict -> Blacklist wins -> Keep blacklist entry
				resolved = append(resolved, entry)
			}
			// Otherwise (unresolved, bypassed, or no explicit conflict row but in whitelist) -> Whitelist wins -> Remove from blacklist
		} else {
			// No conflict with whitelist -> Keep blacklist entry
			resolved = append(resolved, entry)
		}
	}

	return resolved, nil
}

func (c *Compiler) FilterInfrastructureIPs(entries []BlacklistEntry) []BlacklistEntry {
	var filtered []BlacklistEntry
	for _, entry := range entries {
		if !InfrastructureIPs[entry.CIDR] {
			filtered = append(filtered, entry)
		}
	}
	return filtered
}

func (c *Compiler) Sign(snapshot *PolicySnapshot) error {
	// Create an intermediate struct containing only data to sign (excluding Signature and SHA256)
	type snapshotForHashing struct {
		Version       int              `json:"version"`
		Whitelist     []string         `json:"whitelist"`
		Blacklist     []BlacklistEntry `json:"blacklist"`
		UDPPortBlocks []uint16         `json:"udp_port_blocks"`
		Rules         []RuleEntry      `json:"rules"`
	}

	data := snapshotForHashing{
		Version:       snapshot.Version,
		Whitelist:     snapshot.Whitelist,
		Blacklist:     snapshot.Blacklist,
		UDPPortBlocks: snapshot.UDPPortBlocks,
		Rules:         snapshot.Rules,
	}

	jsonBytes, err := json.Marshal(data)
	if err != nil {
		return err
	}

	hash := sha256.Sum256(jsonBytes)
	snapshot.SHA256 = hex.EncodeToString(hash[:])

	if c.privateKey != nil {
		sig := ed25519.Sign(c.privateKey, hash[:])
		snapshot.Signature = hex.EncodeToString(sig)
	}

	return nil
}
