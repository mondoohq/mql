// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"encoding/base64"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"
)

// secretAttributes hold password material: hashes, cleartext, recovery keys,
// replication and proxy credentials. They are never read into a resource.
// Names are lower case and without attribute options.
var secretAttributes = map[string]struct{}{
	// RFC 4519, RFC 3112 and POSIX
	"userpassword":     {},
	"authpassword":     {},
	"unixuserpassword": {},
	"userpkcs12":       {},
	// ppolicy and 389 Directory Server password history (old hashes)
	"pwdhistory":      {},
	"passwordhistory": {},
	// Active Directory
	"unicodepwd":                          {},
	"dbcspwd":                             {},
	"ntpwdhistory":                        {},
	"lmpwdhistory":                        {},
	"supplementalcredentials":             {},
	"msds-managedpassword":                {},
	"ms-mcs-admpwd":                       {},
	"mslaps-password":                     {},
	"mslaps-encryptedpassword":            {},
	"mslaps-encryptedpasswordhistory":     {},
	"mslaps-encrypteddsrmpassword":        {},
	"mslaps-encrypteddsrmpasswordhistory": {},
	"msfve-recoverypassword":              {},
	"msfve-keypackage":                    {},
	"mstpm-ownerinformation":              {},
	"mstpm-owninformationtemp":            {},
	"trustauthincoming":                   {},
	"trustauthoutgoing":                   {},
	"initialauthincoming":                 {},
	"initialauthoutgoing":                 {},
	"currentvalue":                        {},
	"priorvalue":                          {},
	"mspki-accountcredentials":            {},
	"mspki-dpapimasterkeys":               {},
	// Active Directory Services for UNIX
	"mssfu30password": {},
	// Samba and Kerberos schemas
	"sambantpassword":      {},
	"sambalmpassword":      {},
	"sambapasswordhistory": {},
	"krbprincipalkey":      {},
	"krbmkey":              {},
	"krbpwdhistory":        {},
	"krbextradata":         {},
	// FreeIPA: the NT hash kept for trusts, and OTP token secrets
	"ipanthash":      {},
	"ipatokenotpkey": {},
	"ipasecretkey":   {},
	// OpenLDAP configuration (cn=config): root password and the credentials
	// embedded in replication and proxy settings
	"olcrootpw":            {},
	"olcsyncrepl":          {},
	"olcdbidassertbind":    {},
	"olcdbidassertpasswd":  {},
	"olcdbaclbind":         {},
	"olcdbaclpasswd":       {},
	"olcdbacl-passwd":      {},
	"olcdbidassert-passwd": {},
	// 389 Directory Server configuration (cn=config) and the symmetric key
	// that encrypts attributes and replication changelogs
	"nsslapd-rootpw":                       {},
	"nssymmetrickey":                       {},
	"nsds5replicacredentials":              {},
	"nsds5replicabootstrapcredentials":     {},
	"nsmultiplexorcredentials":             {},
	"nsds5replicabootstrapbindcredentials": {},
	// The changes the 389 Directory Server retro changelog records (LDIF that
	// can hold any attribute), and the raw extended operations of the OpenLDAP
	// access log, such as a password change
	"changes": {},
	"reqdata": {},
}

// auditAttributes hold `<attribute>:<change>` values, or for a compare
// `<attribute>=<value>`, in the OpenLDAP access log (slapo-accesslog(5)). A
// value about a secret attribute is password material as well.
var auditAttributes = map[string]struct{}{
	"reqmod":       {},
	"reqold":       {},
	"reqassertion": {},
}

// isSecretValue reports whether one value of an attribute that is otherwise
// safe to read holds password material.
func isSecretValue(name string, value []byte) bool {
	if _, ok := auditAttributes[strings.ToLower(name)]; !ok {
		return false
	}
	i := bytes.IndexAny(value, ":=")
	return i > 0 && isSecretAttribute(string(value[:i]))
}

// isSecretAttribute reports whether an attribute holds password material.
// Attribute options such as ;binary are ignored.
func isSecretAttribute(name string) bool {
	if i := strings.IndexByte(name, ';'); i >= 0 {
		name = name[:i]
	}
	_, ok := secretAttributes[strings.ToLower(name)]
	return ok
}

// entryAttributes turns an entry into a map of attribute name to values,
// leaving out password material. Values that are not valid UTF-8 are
// base64-encoded.
func entryAttributes(e *ldap.Entry) map[string]any {
	return attributesDict(trimAttributes(e))
}

// trimAttributes copies the attributes of an entry that attributesDict
// needs: the name and the raw values, without password material. The copy
// does not share memory with the entry, so the entry can be released.
func trimAttributes(e *ldap.Entry) []*ldap.EntryAttribute {
	res := make([]*ldap.EntryAttribute, 0, len(e.Attributes))
	for _, a := range e.Attributes {
		if isSecretAttribute(a.Name) {
			continue
		}
		values := make([][]byte, 0, len(a.ByteValues))
		for _, v := range a.ByteValues {
			if isSecretValue(a.Name, v) {
				continue
			}
			values = append(values, append([]byte(nil), v...))
		}
		res = append(res, &ldap.EntryAttribute{Name: a.Name, ByteValues: values})
	}
	return res
}

// attributesDict turns trimmed attributes into a map of attribute name to
// values. Values that are not valid UTF-8 are base64-encoded.
func attributesDict(attributes []*ldap.EntryAttribute) map[string]any {
	res := make(map[string]any, len(attributes))
	for _, a := range attributes {
		if isSecretAttribute(a.Name) {
			continue
		}
		values := make([]any, 0, len(a.ByteValues))
		for _, v := range a.ByteValues {
			if utf8.Valid(v) {
				values = append(values, string(v))
			} else {
				values = append(values, base64.StdEncoding.EncodeToString(v))
			}
		}
		res[a.Name] = values
	}
	return res
}

// attr returns the first value of an attribute, matching its name without
// regard to case.
func attr(e *ldap.Entry, name string) string {
	return e.GetEqualFoldAttributeValue(name)
}

// attrs returns all values of an attribute.
func attrs(e *ldap.Entry, name string) []string {
	return e.GetEqualFoldAttributeValues(name)
}

func firstAttr(e *ldap.Entry, names ...string) string {
	for _, n := range names {
		if v := attr(e, n); v != "" {
			return v
		}
	}
	return ""
}

// stringsToAny converts a string slice into a list for llx.ArrayData.
func stringsToAny(values []string) []any {
	res := make([]any, 0, len(values))
	for _, v := range values {
		res = append(res, v)
	}
	return res
}

// uniqueFold removes duplicates, ignoring case, and keeps the first spelling.
// Active Directory lists some controls more than once.
func uniqueFold(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	res := make([]string, 0, len(values))
	for _, v := range values {
		k := strings.ToLower(v)
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		res = append(res, v)
	}
	return res
}

// parseIntPtr parses a decimal attribute value. Empty or malformed values
// give nil.
func parseIntPtr(v string) *int64 {
	if v == "" {
		return nil
	}
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil {
		return nil
	}
	return &n
}

// parseBoolPtr parses an LDAP boolean (TRUE/FALSE) or a 389 Directory Server
// switch (on/off).
func parseBoolPtr(v string) *bool {
	var b bool
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "on", "1", "yes":
		b = true
	case "false", "off", "0", "no":
		b = false
	default:
		return nil
	}
	return &b
}

func boolPtr(b bool) *bool    { return &b }
func int64Ptr(n int64) *int64 { return &n }

// parseGeneralizedTime parses an LDAP GeneralizedTime (RFC 4517 section
// 3.3.13): YYYYMMDDHH[MM[SS]][(.|,)fraction](Z|(+|-)HHMM).
func parseGeneralizedTime(v string) (time.Time, bool) {
	v = strings.TrimSpace(v)
	if len(v) < 11 {
		return time.Time{}, false
	}
	loc := time.UTC
	switch {
	case strings.HasSuffix(v, "Z"):
		v = v[:len(v)-1]
	case len(v) > 5 && (v[len(v)-5] == '+' || v[len(v)-5] == '-'):
		off := v[len(v)-5:]
		h, err1 := strconv.Atoi(off[1:3])
		m, err2 := strconv.Atoi(off[3:5])
		if err1 != nil || err2 != nil {
			return time.Time{}, false
		}
		secs := h*3600 + m*60
		if off[0] == '-' {
			secs = -secs
		}
		loc = time.FixedZone("", secs)
		v = v[:len(v)-5]
	default:
		return time.Time{}, false
	}

	frac := ""
	if i := strings.IndexAny(v, ".,"); i >= 0 {
		frac = v[i+1:]
		v = v[:i]
	}
	var layout string
	switch len(v) {
	case 10:
		layout = "2006010215"
	case 12:
		layout = "200601021504"
	case 14:
		layout = "20060102150405"
	default:
		return time.Time{}, false
	}
	t, err := time.ParseInLocation(layout, v, loc)
	if err != nil {
		return time.Time{}, false
	}
	if frac != "" {
		f, err := strconv.ParseFloat("0."+frac, 64)
		if err != nil {
			return time.Time{}, false
		}
		// The fraction applies to the last unit present.
		unit := time.Second
		switch len(v) {
		case 10:
			unit = time.Hour
		case 12:
			unit = time.Minute
		}
		t = t.Add(time.Duration(f * float64(unit)))
	}
	return t.UTC(), true
}

// generalizedTimePtr is parseGeneralizedTime for an optional value.
func generalizedTimePtr(v string) *time.Time {
	t, ok := parseGeneralizedTime(v)
	if !ok {
		return nil
	}
	return &t
}

// windowsEpochDelta is the number of 100-nanosecond intervals between the
// FILETIME epoch (1601-01-01) and the Unix epoch.
const windowsEpochDelta = 116444736000000000

// fileTimePtr converts an Active Directory FILETIME (100-nanosecond intervals
// since 1601). 0 and the maximum int64 mean "not set" or "never" and give nil.
func fileTimePtr(v string) *time.Time {
	n := parseIntPtr(v)
	if n == nil || *n <= 0 || *n == math.MaxInt64 {
		return nil
	}
	// Counted in seconds: a time.Duration ends in the year 2262, and accounts
	// are set to expire later than that.
	ticks := *n - windowsEpochDelta
	t := time.Unix(ticks/10_000_000, ticks%10_000_000*100).UTC()
	return &t
}

// adIntervalSeconds converts an Active Directory relative interval, a
// negative count of 100-nanosecond intervals such as maxPwdAge, into seconds.
// The minimum int64 means "never" (or "until an administrator unlocks") and
// gives 0, as does 0.
func adIntervalSeconds(v string) *int64 {
	n := parseIntPtr(v)
	if n == nil {
		return nil
	}
	if *n == math.MinInt64 || *n == 0 {
		return int64Ptr(0)
	}
	if *n < 0 {
		return int64Ptr(-*n / 10_000_000)
	}
	return int64Ptr(*n / 10_000_000)
}

// normalizeDN gives a DN a canonical form for comparison: attribute types and
// values lower case, no spaces around separators, separators inside a value
// escaped, and the parts of a multi-valued RDN sorted. A value that does not parse
// as a DN is only lower-cased.
func normalizeDN(dn string) string {
	parsed, err := ldap.ParseDN(dn)
	if err != nil || len(parsed.RDNs) == 0 {
		return strings.ToLower(strings.TrimSpace(dn))
	}
	return joinRDNs(parsed.RDNs)
}

// ancestorDNs returns the normalized DNs above dn, nearest first. A value
// that does not parse as a DN has none.
func ancestorDNs(dn string) []string {
	parsed, err := ldap.ParseDN(dn)
	if err != nil || len(parsed.RDNs) < 2 {
		return nil
	}
	res := make([]string, 0, len(parsed.RDNs)-1)
	for i := 1; i < len(parsed.RDNs); i++ {
		res = append(res, joinRDNs(parsed.RDNs[i:]))
	}
	return res
}

func joinRDNs(rdns []*ldap.RelativeDN) string {
	var b strings.Builder
	for i, rdn := range rdns {
		if i > 0 {
			b.WriteByte(',')
		}
		parts := make([]string, 0, len(rdn.Attributes))
		for _, a := range rdn.Attributes {
			parts = append(parts, strings.ToLower(a.Type)+"="+dnValueEscaper.Replace(strings.ToLower(a.Value)))
		}
		sort.Strings(parts)
		b.WriteString(strings.Join(parts, "+"))
	}
	return b.String()
}

// dnValueEscaper keeps a separator inside an RDN value apart from the
// separators of the DN: `cn=a\,ou=b` is one RDN, `cn=a,ou=b` is two.
var dnValueEscaper = strings.NewReplacer(`\`, `\\`, `,`, `\,`, `+`, `\+`)

// memberDN strips the optional unique identifier from a uniqueMember value
// (RFC 4517 NameAndOptionalUID), such as `uid=a,dc=x#'0101'B`.
func memberDN(v string) string {
	if i := strings.LastIndex(v, "#'"); i >= 0 && strings.HasSuffix(v, "'B") {
		return v[:i]
	}
	return v
}

// OIDs and values that identify a directory product in the root DSE.
const (
	capActiveDirectory = "1.2.840.113556.1.4.800"

	ProductOpenLDAP          = "OpenLDAP"
	Product389               = "389 Directory Server"
	ProductRedHatDS          = "Red Hat Directory Server"
	ProductActiveDirectory   = "Active Directory"
	ProductSambaAD           = "Samba Active Directory"
	productUnknownWithNoName = ""
)

// detectProduct derives the directory product from the root DSE.
func detectProduct(rootDSE *ldap.Entry) string {
	if rootDSE == nil {
		return productUnknownWithNoName
	}
	vendor := attr(rootDSE, "vendorName")
	version := attr(rootDSE, "vendorVersion")
	lvendor := strings.ToLower(vendor)
	switch {
	case strings.HasPrefix(lvendor, "samba"):
		return ProductSambaAD
	case containsFold(attrs(rootDSE, "supportedCapabilities"), capActiveDirectory):
		return ProductActiveDirectory
	case containsFold(attrs(rootDSE, "objectClass"), "OpenLDAProotDSE"):
		return ProductOpenLDAP
	case strings.HasPrefix(lvendor, "389"):
		return Product389
	case strings.HasPrefix(strings.ToLower(version), "red hat-directory"):
		return ProductRedHatDS
	}
	return vendor
}

// isActiveDirectory reports whether the server speaks the Active Directory
// schema (Microsoft and Samba).
func isActiveDirectory(product string) bool {
	return product == ProductActiveDirectory || product == ProductSambaAD
}

// is389 reports whether the server is a 389 Directory Server build.
func is389(product string) bool {
	return product == Product389 || product == ProductRedHatDS
}

func containsFold(values []string, want string) bool {
	for _, v := range values {
		if strings.EqualFold(v, want) {
			return true
		}
	}
	return false
}
