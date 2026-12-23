// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/base64"
	"encoding/binary"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

func buildDNSZoneProperty(id uint32, value uint64) []byte {
	buf := make([]byte, 28)
	binary.LittleEndian.PutUint32(buf[0:4], 8)  // data length
	binary.LittleEndian.PutUint32(buf[4:8], 0)  // name length
	binary.LittleEndian.PutUint32(buf[8:12], 0) // flags
	binary.LittleEndian.PutUint32(buf[12:16], 1)
	binary.LittleEndian.PutUint32(buf[16:20], id)
	binary.LittleEndian.PutUint64(buf[20:28], value)
	return buf
}

func TestParseDNSZoneProperty(t *testing.T) {
	prop, ok := parseDNSZoneProperty(buildDNSZoneProperty(dnsZonePropertyAllowUpdate, dnsZoneAllowUpdateOnly))
	if !ok {
		t.Fatal("expected property to parse")
	}
	if prop.id != dnsZonePropertyAllowUpdate {
		t.Fatalf("prop.id = %d", prop.id)
	}
	value, ok := prop.uint64()
	if !ok {
		t.Fatal("expected integer value")
	}
	if value != dnsZoneAllowUpdateOnly {
		t.Fatalf("value = %d", value)
	}
}

func TestDeriveDNSZoneSettings(t *testing.T) {
	zoneType, dynamicUpdate, secureOnly := deriveDNSZoneSettings([][]byte{
		buildDNSZoneProperty(dnsZonePropertyType, 1),
		buildDNSZoneProperty(dnsZonePropertyAllowUpdate, dnsZoneAllowUpdateOnly),
	})
	if zoneType != "Primary" {
		t.Fatalf("zoneType = %q", zoneType)
	}
	if !*dynamicUpdate {
		t.Fatal("expected dynamicUpdate true")
	}
	if !*secureOnly {
		t.Fatal("expected secureOnly true")
	}

	zoneType, dynamicUpdate, secureOnly = deriveDNSZoneSettings([][]byte{
		buildDNSZoneProperty(dnsZonePropertyType, 0),
		buildDNSZoneProperty(dnsZonePropertyAllowUpdate, dnsZoneAllowUpdateBoth),
	})
	if zoneType != "Cache" {
		t.Fatalf("zoneType = %q", zoneType)
	}
	if !*dynamicUpdate {
		t.Fatal("expected dynamicUpdate true")
	}
	if *secureOnly {
		t.Fatal("expected secureOnly false")
	}
}

func TestDNSPropertyValues(t *testing.T) {
	// Measured: Samba 4.22.11 AD DC (Debian trixie), 2026-12-19. The
	// dNSProperty values of a new domain's zone, as the DC returned them to a
	// search that asked for dnsProperty: under the schema's spelling. The
	// second value is DSPROPERTY_ZONE_ALLOW_UPDATE with one data byte, 2
	// (secure only).
	measured := []string{
		"BAAAAAAAAAAAAAAAAQAAAAEAAAABAAAAAAAAAA==",
		"AQAAAAAAAAAAAAAAAQAAAAIAAAACAAAAAA==",
		"CAAAAAAAAAAAAAAAAQAAAAgAAAAAAAAAAAAAAAAAAAA=",
		"BAAAAAAAAAAAAAAAAQAAABAAAACoAAAAAAAAAA==",
		"BAAAAAAAAAAAAAAAAQAAACAAAACoAAAAAAAAAA==",
		"BAAAAAAAAAAAAAAAAQAAAEAAAAAAAAAAAAAAAA==",
		"BAAAAAAAAAAAAAAAAQAAABIAAAAAAAAAAAAAAA==",
	}
	values := make([][]byte, 0, len(measured))
	for _, v := range measured {
		raw, err := base64.StdEncoding.DecodeString(v)
		if err != nil {
			t.Fatal(err)
		}
		values = append(values, raw)
	}
	entry := &ldap.Entry{Attributes: []*ldap.EntryAttribute{{Name: "dNSProperty", ByteValues: values}}}

	zoneType, dynamicUpdate, secureOnly := deriveDNSZoneSettings(dnsPropertyValues(entry))
	if zoneType != "Primary" {
		t.Fatalf("zoneType = %q", zoneType)
	}
	if !*dynamicUpdate || !*secureOnly {
		t.Fatalf("dynamicUpdate = %v, secureOnly = %v; want both true", *dynamicUpdate, *secureOnly)
	}

	// Measured: the _msdcs zone of a new Samba 4.22.10 domain has no
	// dNSProperty, 2026-12-22. samba-tool dns zoneinfo reports secure updates.
	got := dnsPropertyValues(&ldap.Entry{})
	if len(got) != 0 {
		t.Fatalf("got %d values for an entry without dNSProperty", len(got))
	}
	if _, dynamicUpdate, secureOnly := deriveDNSZoneSettings(got); dynamicUpdate != nil || secureOnly != nil {
		t.Fatal("an unpublished update setting must be nil, not false")
	}
}
