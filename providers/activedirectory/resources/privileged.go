// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/binary"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers/activedirectory/connection"
)

// privilegedGroupDef describes a well-known privileged AD group by its
// relative identifier and the scope it belongs to.
type privilegedGroupDef struct {
	RID   string // e.g. "512"
	Base  string // "domain", "forest", or "builtin"
	Label string // human-readable name, e.g. "Domain Admins"
}

// ridProtectedUsers is the RID of Protected Users. The group is resolved
// with the privileged groups so protectedUser can be answered, but it grants
// no privilege: it restricts its members.
const ridProtectedUsers = "525"

// privilegedGroups enumerates the eight well-known privileged groups that
// security assessments universally flag, plus Protected Users (see
// grantsPrivilege).
var privilegedGroups = []privilegedGroupDef{
	// Current-domain groups — SID prefix is the domain SID.
	{RID: "512", Base: "domain", Label: "Domain Admins"},
	{RID: ridProtectedUsers, Base: "domain", Label: "Protected Users"},

	// Forest-root groups — SID prefix is the root domain SID.
	{RID: "518", Base: "forest", Label: "Schema Admins"},
	{RID: "519", Base: "forest", Label: "Enterprise Admins"},

	// BUILTIN groups — SID prefix is S-1-5-32.
	{RID: "544", Base: "builtin", Label: "Administrators"},
	{RID: "548", Base: "builtin", Label: "Account Operators"},
	{RID: "549", Base: "builtin", Label: "Server Operators"},
	{RID: "550", Base: "builtin", Label: "Print Operators"},
	{RID: "551", Base: "builtin", Label: "Backup Operators"},
}

// privilegedDirectory is what the privileged group lookups read from the
// connection.
type privilegedDirectory interface {
	BaseDN() string
	RootDomainDN() string
	DomainSID() string
	RootDomainSID() string
	DomainNamingContexts() []string
	Search(req *ldap.SearchRequest) ([]*ldap.Entry, error)
	CachedFetch(key string, fn func() (any, error)) (any, error)
}

// searchNamingContext runs one search below a naming context. A context that
// this server does not hold answers "no such object" or a referral, and has no
// entries to offer. Every other failure (a time or size limit, a dropped
// connection, a refusal) is returned: the entries are then unknown, and leaving
// them out would report their accounts as not privileged.
func searchNamingContext(dir privilegedDirectory, searchBase, filter string, attributes []string) ([]*ldap.Entry, error) {
	entries, err := dir.Search(ldap.NewSearchRequest(
		searchBase,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases, 0, 0, false,
		filter,
		attributes,
		nil,
	))
	if err == nil {
		return entries, nil
	}
	if ldap.IsErrorAnyOf(err, ldap.LDAPResultNoSuchObject, ldap.LDAPResultReferral) {
		log.Debug().Err(err).Str("searchBase", searchBase).Msg("activedirectory> naming context is not on this server")
		return nil, nil
	}
	return nil, fmt.Errorf("searching %q: %w", searchBase, err)
}

// grantsPrivilege reports whether membership in the group makes an account
// privileged. Protected Users is the one group in privilegedGroups that
// does not.
func (pg privilegedGroupDef) grantsPrivilege() bool {
	return pg.RID != ridProtectedUsers
}

func privilegedGroupSID(dir privilegedDirectory, pg privilegedGroupDef) (string, error) {
	switch pg.Base {
	case "domain":
		return dir.DomainSID() + "-" + pg.RID, nil
	case "forest":
		return dir.RootDomainSID() + "-" + pg.RID, nil
	case "builtin":
		return "S-1-5-32-" + pg.RID, nil
	default:
		return "", fmt.Errorf("unknown privileged group base %q", pg.Base)
	}
}

// privilegedMemberships holds sets of distinguished names that are (recursively)
// members of each well-known privileged group.
type privilegedMemberships struct {
	DomainAdmins     map[string]bool
	EnterpriseAdmins map[string]bool
	SchemaAdmins     map[string]bool
	ProtectedUsers   map[string]bool
	AllPrivileged    map[string]bool // union of all privileged group members
	// PrivilegedGroups holds the privileged groups and the groups nested in
	// them, by lower-case DN. Protected Users is not one of them: it grants
	// no privilege.
	PrivilegedGroups map[string]bool
	// nestedGroupFields maps the SID of every group nested in one of the
	// well-known groups to the fields of the groups that hold it. An account
	// whose primary group is a nested group is a member as well.
	nestedGroupFields map[string][]string
}

// ---------------------------------------------------------------------------
// SID encoding helpers
// ---------------------------------------------------------------------------

// sidStringToBytes converts a canonical SID string (e.g. "S-1-5-21-…-512")
// to its binary representation — the inverse of connection.DecodeSID.
func sidStringToBytes(sidStr string) ([]byte, error) {
	parts := strings.Split(sidStr, "-")
	// Minimum: S-<rev>-<authority>  → 3 parts
	if len(parts) < 3 || strings.ToUpper(parts[0]) != "S" {
		return nil, fmt.Errorf("invalid SID string: %s", sidStr)
	}

	revision, err := strconv.ParseUint(parts[1], 10, 8)
	if err != nil {
		return nil, fmt.Errorf("bad SID revision %q: %w", parts[1], err)
	}

	authority, err := strconv.ParseUint(parts[2], 10, 48)
	if err != nil {
		return nil, fmt.Errorf("bad SID authority %q: %w", parts[2], err)
	}

	subAuthCount := len(parts) - 3
	// The binary SID encodes SubAuthorityCount in a single byte (buf[1] below),
	// so a valid SID has at most 255 sub-authorities. Reject anything larger
	// before sizing the buffer, both to keep the encoding correct and to avoid
	// computing an allocation size from an unbounded, externally-derived value.
	if subAuthCount > 255 {
		return nil, fmt.Errorf("invalid SID string: too many sub-authorities (%d): %s", subAuthCount, sidStr)
	}
	buf := make([]byte, 8+4*subAuthCount)

	buf[0] = byte(revision)
	buf[1] = byte(subAuthCount)

	// Authority is stored big-endian in bytes [2..7].
	buf[2] = byte(authority >> 40)
	buf[3] = byte(authority >> 32)
	buf[4] = byte(authority >> 24)
	buf[5] = byte(authority >> 16)
	buf[6] = byte(authority >> 8)
	buf[7] = byte(authority)

	for i := range subAuthCount {
		sa, err := strconv.ParseUint(parts[3+i], 10, 32)
		if err != nil {
			return nil, fmt.Errorf("bad SID sub-authority %q: %w", parts[3+i], err)
		}
		binary.LittleEndian.PutUint32(buf[8+4*i:], uint32(sa))
	}

	return buf, nil
}

// escapeBinaryForLDAP produces an LDAP-safe hex-escaped string from raw bytes,
// e.g. []byte{0x01, 0x05} → `\01\05`.
func escapeBinaryForLDAP(b []byte) string {
	var sb strings.Builder
	sb.Grow(len(b) * 3)
	for _, c := range b {
		fmt.Fprintf(&sb, "\\%02x", c)
	}
	return sb.String()
}

// ---------------------------------------------------------------------------
// Privileged group resolution
// ---------------------------------------------------------------------------

// resolvePrivilegedGroupDNs looks up the distinguished name of each well-known
// privileged group by constructing its expected SID and querying LDAP with a
// binary-escaped objectSid filter.
//
// The returned map is keyed by SID string → DN. Groups that don't exist in the
// directory (e.g. Enterprise Admins in a child domain) are silently skipped.
func resolvePrivilegedGroupDNs(dir privilegedDirectory) (map[string]string, error) {
	type privilegedGroupQuery struct {
		sidFilter string
	}

	queriesByBase := make(map[string][]privilegedGroupQuery)
	for _, pg := range privilegedGroups {
		sidStr, err := privilegedGroupSID(dir, pg)
		if err != nil {
			return nil, err
		}

		sidBytes, err := sidStringToBytes(sidStr)
		if err != nil {
			return nil, fmt.Errorf("encoding SID %s for %s: %w", sidStr, pg.Label, err)
		}

		searchBase := dir.BaseDN()
		if pg.Base == "forest" {
			searchBase = dir.RootDomainDN()
		}
		if searchBase == "" {
			continue
		}

		queriesByBase[searchBase] = append(queriesByBase[searchBase], privilegedGroupQuery{
			sidFilter: fmt.Sprintf("(objectSid=%s)", escapeBinaryForLDAP(sidBytes)),
		})
	}

	result := make(map[string]string, len(privilegedGroups))
	for searchBase, queries := range queriesByBase {
		filterParts := make([]string, 0, len(queries))
		for _, query := range queries {
			filterParts = append(filterParts, query.sidFilter)
		}

		// BUILTIN groups live under CN=Builtin which is always under baseDN,
		// but forest-root groups may not exist in this domain at all.
		entries, err := searchNamingContext(dir, searchBase,
			fmt.Sprintf("(&(objectClass=group)(|%s))", strings.Join(filterParts, "")),
			[]string{"distinguishedName", "objectSid"})
		if err != nil {
			return nil, err
		}

		for _, entry := range entries {
			sidStr, err := connection.DecodeSID(connection.GetBinaryAttr(entry, "objectSid"))
			if err != nil || sidStr == "" {
				continue
			}
			result[sidStr] = entry.DN
		}
	}

	return result, nil
}

// labelForRID returns the label index used by privilegedMemberships for the
// given group. Only the four groups that have dedicated sets are tracked; the
// rest contribute only to AllPrivileged.
var ridToField = map[string]string{
	"512": "DomainAdmins",
	"519": "EnterpriseAdmins",
	"518": "SchemaAdmins",
	"525": "ProtectedUsers",
}

// markPrivileged records a distinguished name in the group's dedicated set,
// when it has one, and in the union set unless the group is Protected Users,
// which grants no privilege.
func markPrivileged(pm *privilegedMemberships, field, dn string) {
	if field != "ProtectedUsers" {
		pm.AllPrivileged[dn] = true
	}

	switch field {
	case "DomainAdmins":
		pm.DomainAdmins[dn] = true
	case "EnterpriseAdmins":
		pm.EnterpriseAdmins[dn] = true
	case "SchemaAdmins":
		pm.SchemaAdmins[dn] = true
	case "ProtectedUsers":
		pm.ProtectedUsers[dn] = true
	}
}

// markPrivilegedGroups records a well-known group and every group nested in
// it (LDAP_MATCHING_RULE_IN_CHAIN): in PrivilegedGroups when the group grants
// privilege, and the nested ones by SID in nestedGroupFields.
func markPrivilegedGroups(dir privilegedDirectory, pm *privilegedMemberships, pg privilegedGroupDef, groupDN string) error {
	if pg.grantsPrivilege() {
		pm.PrivilegedGroups[strings.ToLower(groupDN)] = true
	}

	filter := fmt.Sprintf("(&(objectClass=group)(memberOf:1.2.840.113556.1.4.1941:=%s))", ldap.EscapeFilter(groupDN))
	searchBases := []string{dir.BaseDN()}
	if pg.Base == "forest" {
		searchBases = dir.DomainNamingContexts()
	}
	for _, searchBase := range searchBases {
		entries, err := searchNamingContext(dir, searchBase, filter, []string{"distinguishedName", "objectSid"})
		if err != nil {
			return fmt.Errorf("resolving the groups nested in %s: %w", pg.Label, err)
		}
		for _, entry := range entries {
			if pg.grantsPrivilege() {
				pm.PrivilegedGroups[strings.ToLower(entry.DN)] = true
			}
			if sid, err := connection.DecodeSID(connection.GetBinaryAttr(entry, "objectSid")); err == nil && sid != "" {
				pm.nestedGroupFields[sid] = append(pm.nestedGroupFields[sid], ridToField[pg.RID])
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Primary group membership
// ---------------------------------------------------------------------------
//
// An account's primary group is stored as the primaryGroupID attribute (a RID
// relative to the account's own domain) and is a full membership: the account
// is a member of that group even though the group never appears in memberOf
// and the account never appears in the group's member attribute. The
// LDAP_MATCHING_RULE_IN_CHAIN queries above therefore cannot see it, so it is
// resolved separately here.

// primaryGroupRecord is one account's primary group assignment, as read from
// LDAP.
type primaryGroupRecord struct {
	dn             string
	objectSID      string
	primaryGroupID int64
}

// domainSIDFromObjectSID strips the trailing RID from an object SID, yielding
// the SID of the domain that issued it. It returns "" for SIDs that no domain
// issued, such as the well-known S-1-5-11 (Authenticated Users) or a BUILTIN
// SID like S-1-5-32-544, neither of which can prefix a primaryGroupID.
func domainSIDFromObjectSID(objectSID string) string {
	// A domain account SID is S-1-5-21-<a>-<b>-<c>-<rid>: eight dash-separated
	// parts. Anything shorter has no domain prefix to extract.
	parts := strings.Split(objectSID, "-")
	if len(parts) < 8 {
		return ""
	}
	return strings.Join(parts[:len(parts)-1], "-")
}

// primaryGroupSIDForAccount resolves an account's primaryGroupID to the SID of
// the group it names. The RID is relative to the domain that issued the
// account's own SID, which keeps this correct in a multi-domain forest.
func primaryGroupSIDForAccount(objectSID string, primaryGroupID int64) string {
	if primaryGroupID <= 0 {
		return ""
	}
	domainSID := domainSIDFromObjectSID(objectSID)
	if domainSID == "" {
		return ""
	}
	return domainSID + "-" + strconv.FormatInt(primaryGroupID, 10)
}

// primaryGroupCandidateRIDs returns the RIDs of the indexed groups, each once
// and sorted. These are the primaryGroupID values worth searching for.
func primaryGroupCandidateRIDs(sidToFields map[string][]string) []string {
	rids := make([]string, 0, len(sidToFields))
	for sid := range sidToFields {
		rids = append(rids, sid[strings.LastIndexByte(sid, '-')+1:])
	}
	slices.Sort(rids)
	return slices.Compact(rids)
}

// primaryGroupSearchFilter builds the LDAP filter that selects every account
// whose primaryGroupID is one of the given privileged RIDs. It returns "" when
// there is nothing to search for.
func primaryGroupSearchFilter(rids []string) string {
	if len(rids) == 0 {
		return ""
	}
	parts := make([]string, 0, len(rids))
	for _, rid := range rids {
		parts = append(parts, fmt.Sprintf("(primaryGroupID=%s)", ldap.EscapeFilter(rid)))
	}
	return fmt.Sprintf("(&%s(|%s))", userObjectFilter, strings.Join(parts, ""))
}

// privilegedGroupSIDIndex maps the SID of every group that can be a primary
// group and leads to a well-known group, by being it or by being nested in it,
// to the privilegedMemberships fields it feeds. Groups that only contribute to
// AllPrivileged map to "".
func privilegedGroupSIDIndex(dir privilegedDirectory, nestedGroupFields map[string][]string) (map[string][]string, error) {
	index := make(map[string][]string, len(privilegedGroups)+len(nestedGroupFields))
	for sid, fields := range nestedGroupFields {
		// BUILTIN groups are domain-local and can never be a primary group.
		if domainSIDFromObjectSID(sid) != "" {
			index[sid] = append(index[sid], fields...)
		}
	}
	for _, pg := range privilegedGroups {
		if pg.Base == "builtin" {
			continue
		}
		sidStr, err := privilegedGroupSID(dir, pg)
		if err != nil {
			return nil, err
		}
		// A group SID with no domain prefix means the domain SID was never
		// discovered; skip it rather than indexing a bare "-512".
		if strings.HasPrefix(sidStr, "-") {
			continue
		}
		index[sidStr] = append(index[sidStr], ridToField[pg.RID])
	}
	return index, nil
}

// primaryGroupLookupBatchSize bounds the terms of one search filter.
const primaryGroupLookupBatchSize = 200

// fetchPrimaryGroupRecords reads every account whose primaryGroupID is one of
// the RIDs, across all domain naming contexts the connection knows.
func fetchPrimaryGroupRecords(dir privilegedDirectory, rids []string) ([]primaryGroupRecord, error) {
	var records []primaryGroupRecord
	for batch := range slices.Chunk(rids, primaryGroupLookupBatchSize) {
		found, err := fetchPrimaryGroupRecordBatch(dir, batch)
		if err != nil {
			return nil, err
		}
		records = append(records, found...)
	}
	return records, nil
}

func fetchPrimaryGroupRecordBatch(dir privilegedDirectory, rids []string) ([]primaryGroupRecord, error) {
	filter := primaryGroupSearchFilter(rids)
	if filter == "" {
		return nil, nil
	}

	searchBases := dir.DomainNamingContexts()
	if len(searchBases) == 0 {
		searchBases = []string{dir.BaseDN()}
	}

	seen := make(map[string]bool)
	var records []primaryGroupRecord

	for _, searchBase := range searchBases {
		if searchBase == "" {
			continue
		}

		entries, err := searchNamingContext(dir, searchBase, filter, []string{"distinguishedName", "objectSid", "primaryGroupID"})
		if err != nil {
			return nil, err
		}

		for _, entry := range entries {
			dn := entry.DN
			if dn == "" || seen[dn] {
				continue
			}
			seen[dn] = true

			sidStr, err := connection.DecodeSID(connection.GetBinaryAttr(entry, "objectSid"))
			if err != nil {
				log.Warn().Err(err).Str("dn", dn).Msg("failed to decode SID for primary group lookup")
				continue
			}

			records = append(records, primaryGroupRecord{
				dn:             dn,
				objectSID:      sidStr,
				primaryGroupID: parseInt64Attr(entry.GetAttributeValue("primaryGroupID")),
			})
		}
	}

	return records, nil
}

// applyPrimaryGroupMemberships folds primary group membership into the
// privileged sets. sidToFields maps a group SID to the privilegedMemberships
// fields it feeds.
func applyPrimaryGroupMemberships(pm *privilegedMemberships, sidToFields map[string][]string, records []primaryGroupRecord) {
	for _, rec := range records {
		if rec.dn == "" {
			continue
		}

		groupSID := primaryGroupSIDForAccount(rec.objectSID, rec.primaryGroupID)
		if groupSID == "" {
			continue
		}

		for _, field := range sidToFields[groupSID] {
			markPrivileged(pm, field, rec.dn)
		}
	}
}

// addPrimaryGroupMemberships resolves and folds primary group membership into
// the already-populated privileged sets.
func addPrimaryGroupMemberships(dir privilegedDirectory, pm *privilegedMemberships) error {
	index, err := privilegedGroupSIDIndex(dir, pm.nestedGroupFields)
	if err != nil {
		return err
	}
	if len(index) == 0 {
		return nil
	}

	records, err := fetchPrimaryGroupRecords(dir, primaryGroupCandidateRIDs(index))
	if err != nil {
		return err
	}

	applyPrimaryGroupMemberships(pm, index, records)
	return nil
}

// buildPrivilegedMembershipSets returns the members of the well-known privileged
// groups, resolved once per scan. A failure is kept as well: every user asks for
// the sets, and repeating searches that ran into a limit would load the domain
// controller once per account.
func buildPrivilegedMembershipSets(dir privilegedDirectory) (*privilegedMemberships, error) {
	type outcome struct {
		memberships *privilegedMemberships
		err         error
	}
	raw, err := dir.CachedFetch("privilegedMemberships", func() (any, error) {
		pm, err := resolvePrivilegedMemberships(dir)
		return outcome{memberships: pm, err: err}, nil
	})
	if err != nil {
		return nil, err
	}
	res := raw.(outcome)
	return res.memberships, res.err
}

// resolvePrivilegedMemberships resolves all well-known privileged group
// memberships via recursive LDAP queries. It returns the complete sets or an
// error, never a partial result.
func resolvePrivilegedMemberships(dir privilegedDirectory) (*privilegedMemberships, error) {
	groupDNs, err := resolvePrivilegedGroupDNs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolving privileged group DNs: %w", err)
	}

	pm := &privilegedMemberships{
		DomainAdmins:     make(map[string]bool),
		EnterpriseAdmins: make(map[string]bool),
		SchemaAdmins:     make(map[string]bool),
		ProtectedUsers:   make(map[string]bool),
		AllPrivileged:    make(map[string]bool),
		PrivilegedGroups: make(map[string]bool),

		nestedGroupFields: make(map[string][]string),
	}

	for _, pg := range privilegedGroups {
		sidStr, err := privilegedGroupSID(dir, pg)
		if err != nil {
			return nil, err
		}

		groupDN, ok := groupDNs[sidStr]
		if !ok {
			continue
		}
		if err := markPrivilegedGroups(dir, pm, pg, groupDN); err != nil {
			return nil, err
		}

		// Recursive membership via LDAP_MATCHING_RULE_IN_CHAIN.
		filter := fmt.Sprintf(
			"(&(objectCategory=person)(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:=%s))",
			ldap.EscapeFilter(groupDN),
		)

		searchBases := []string{dir.BaseDN()}
		if pg.Base == "forest" {
			searchBases = dir.DomainNamingContexts()
		}

		field := ridToField[pg.RID]
		for _, searchBase := range searchBases {
			entries, err := searchNamingContext(dir, searchBase, filter, []string{"distinguishedName"})
			if err != nil {
				return nil, fmt.Errorf("resolving the members of %s: %w", pg.Label, err)
			}

			for _, entry := range entries {
				markPrivileged(pm, field, entry.DN)
			}
		}
	}

	// Primary group membership is invisible to the memberOf chain above,
	// so fold it in separately.
	if err := addPrimaryGroupMemberships(dir, pm); err != nil {
		return nil, fmt.Errorf("resolving primary group memberships: %w", err)
	}

	return pm, nil
}
