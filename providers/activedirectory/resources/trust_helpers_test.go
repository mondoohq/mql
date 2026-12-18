// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import "testing"

func TestParseTrustType(t *testing.T) {
	tests := []struct {
		name         string
		sourceDomain string
		targetDomain string
		trustType    int64
		trustAttrs   int64
		want         string
	}{
		{name: "downlevel", trustType: trustTypeDownlevel, want: "Downlevel"},
		{name: "mit", trustType: trustTypeMIT, want: "MIT"},
		{name: "aad", trustType: trustTypeAAD, want: "AzureAD"},
		{name: "forest", trustType: trustTypeUplevel, trustAttrs: trustAttrForestTransitive, want: "Forest"},
		{name: "parent child", sourceDomain: "child.example.com", targetDomain: "example.com", trustType: trustTypeUplevel, trustAttrs: trustAttrWithinForest, want: "ParentChild"},
		{name: "cross link", sourceDomain: "emea.example.com", targetDomain: "apac.example.com", trustType: trustTypeUplevel, trustAttrs: trustAttrWithinForest, want: "CrossLink"},
		{name: "external", trustType: trustTypeUplevel, want: "External"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseTrustType(tt.sourceDomain, tt.targetDomain, tt.trustType, tt.trustAttrs)
			if got != tt.want {
				t.Fatalf("parseTrustType() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestTrustAttributeHelpers(t *testing.T) {
	attrs := int64(trustAttrCrossOrganization | trustAttrTreatAsExternal | trustAttrUsesAESKeys | trustAttrCrossOrganizationEnableTGTDelegation)
	if !trustUsesSelectiveAuthentication(attrs) {
		t.Fatal("expected selective authentication")
	}
	if !trustUsesAES(attrs, 0) {
		t.Fatal("expected AES")
	}
	if !trustAllowsTGTDelegation(attrs) {
		t.Fatal("expected TGT delegation")
	}
	if !trustHasSIDHistoryEnabled(attrs) {
		t.Fatal("expected SID history enabled")
	}
	if trustHasSIDFilteringEnabled(attrs) {
		t.Fatal("did not expect SID filtering")
	}
	if trustUsesRC4(trustTypeUplevel, attrs, 0) {
		t.Fatal("did not expect RC4 for uplevel trust with AES enabled")
	}
	if !trustUsesRC4(trustTypeUplevel, int64(trustAttrWithinForest), 0) {
		t.Fatal("expected RC4 for uplevel trust without AES keys")
	}
	if !trustUsesRC4(trustTypeMIT, int64(trustAttrUsesRC4Encryption), 0) {
		t.Fatal("expected RC4 for MIT trust")
	}
}

func TestTrustEncryptionFromSupportedEncTypes(t *testing.T) {
	// Synthetic: values follow the msDS-SupportedEncryptionTypes bit layout
	// (0x04 RC4, 0x08 AES128, 0x10 AES256); no live trust was available.
	tests := []struct {
		name       string
		trustType  int64
		trustAttrs int64
		encTypes   int64
		wantAES    bool
		wantRC4    bool
	}{
		// AES-only trust (the Domains and Trusts "supports Kerberos AES" option)
		// without the trustAttributes AES flag.
		{name: "aes only", trustType: trustTypeUplevel, trustAttrs: trustAttrForestTransitive, encTypes: 0x18, wantAES: true, wantRC4: false},
		{name: "aes and rc4", trustType: trustTypeUplevel, encTypes: 0x1c, wantAES: true, wantRC4: true},
		{name: "rc4 only despite aes attribute", trustType: trustTypeUplevel, trustAttrs: trustAttrUsesAESKeys, encTypes: 0x04, wantAES: false, wantRC4: true},
		{name: "mit realm aes only", trustType: trustTypeMIT, trustAttrs: trustAttrUsesRC4Encryption, encTypes: 0x10, wantAES: true, wantRC4: false},
		{name: "unset falls back to attributes", trustType: trustTypeUplevel, encTypes: 0, wantAES: false, wantRC4: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := trustUsesAES(tt.trustAttrs, tt.encTypes); got != tt.wantAES {
				t.Fatalf("trustUsesAES() = %v, want %v", got, tt.wantAES)
			}
			if got := trustUsesRC4(tt.trustType, tt.trustAttrs, tt.encTypes); got != tt.wantRC4 {
				t.Fatalf("trustUsesRC4() = %v, want %v", got, tt.wantRC4)
			}
		})
	}
}
