// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseDropletID(t *testing.T) {
	tests := []struct {
		name   string
		input  string
		wantID int64
		wantOK bool
	}{
		{"bare numeric id", "12345", 12345, true},
		{"droplet urn", "do:droplet:678", 678, true},
		{"whitespace trimmed", "  99 ", 99, true},
		{"non-droplet urn", "do:loadbalancer:abc-123", 0, false},
		{"dbaas urn", "do:dbaas:uuid", 0, false},
		{"empty", "", 0, false},
		{"non-numeric", "abc", 0, false},
		{"droplet urn missing id", "do:droplet:", 0, false},
		{"malformed urn extra segment", "do:droplet:12:34", 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			id, ok := parseDropletID(tt.input)
			assert.Equal(t, tt.wantOK, ok)
			assert.Equal(t, tt.wantID, id)
		})
	}
}

func TestDoURNId(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"load balancer urn", "do:loadbalancer:abc-123", "abc-123"},
		{"dbaas urn", "do:dbaas:cluster-uuid", "cluster-uuid"},
		{"kubernetes urn", "do:kubernetes:k8s-uuid", "k8s-uuid"},
		{"bare id passes through", "plain-id", "plain-id"},
		{"whitespace trimmed", "  x ", "x"},
		{"empty", "", ""},
		{"prefix only yields empty tail", "do:", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, doURNId(tt.input))
		})
	}
}

func TestResourceURN(t *testing.T) {
	assert.Equal(t, "do:kubernetes:bd5f5959-5e1e-4205-a714-a914373942af", resourceURN("kubernetes", "bd5f5959-5e1e-4205-a714-a914373942af"))
	assert.Equal(t, "do:droplet:3164444", resourceURN("droplet", "3164444"))
	assert.Equal(t, "do:space:static-assets", resourceURN("space", "static-assets"))
	// An unknown id must not produce a URN that could match an entry.
	assert.Equal(t, "", resourceURN("droplet", ""))
	assert.Equal(t, "", resourceURN("", "123"))
}

// Synthetic: assignment lists of two projects, with a blank entry and a URN
// listed by both; no live account showed this.
func TestAddProjectURNs(t *testing.T) {
	idx := map[string]string{}
	addProjectURNs(idx, "prod", []string{"do:kubernetes:abc", " do:space:logs ", ""})
	addProjectURNs(idx, "dev", []string{"do:droplet:42", "do:kubernetes:abc"})

	assert.Equal(t, map[string]string{
		"do:kubernetes:abc": "prod",
		"do:space:logs":     "prod",
		"do:droplet:42":     "dev",
	}, idx)
}
