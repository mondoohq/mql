// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import "testing"

func TestBackupKeyAlgorithm(t *testing.T) {
	cases := map[string]string{
		// Documented: NO_Encryption is what msdb.dbo.backupset records for a
		// backup that is not encrypted.
		"NO_Encryption": "",
		// Synthetic: NULL read as an empty string.
		"":                "",
		"aes_256":         "aes_256",
		"AES_128":         "AES_128",
		"triple_des_3key": "triple_des_3key",
	}
	for in, want := range cases {
		if got := backupKeyAlgorithm(in); got != want {
			t.Errorf("backupKeyAlgorithm(%q) = %q, want %q", in, got, want)
		}
	}
}
