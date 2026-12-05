// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package eos

import (
	"errors"
	"testing"

	"github.com/aristanetworks/goeapi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeReply is what the fake device answers for one command and encoding.
type fakeReply struct {
	result map[string]any
	// errors are the reasons EOS gives when it refuses the command.
	errors []string
}

// fakeConn answers eAPI requests from a table keyed by "<encoding> <command>"
// and records which keys were asked for. A key missing from the table is
// refused the way EOS refuses a command it does not have.
type fakeConn struct {
	replies map[string]fakeReply
	asked   []string
}

func (f *fakeConn) Execute(commands []any, encoding string) (*goeapi.JSONRPCResponse, error) {
	cmd := commands[len(commands)-1].(string)
	key := encoding + " " + cmd
	f.asked = append(f.asked, key)
	r, ok := f.replies[key]
	if !ok {
		r = fakeReply{errors: []string{"Invalid input (at token 2: '" + cmd + "')"}}
	}
	if r.errors != nil {
		errs := make([]any, len(r.errors))
		for i, e := range r.errors {
			errs[i] = e
		}
		return &goeapi.JSONRPCResponse{
			Error: &goeapi.RespError{Code: 1002, Message: "CLI command 2 of 2 '" + cmd + "' failed: invalid command", Data: []any{map[string]any{}, map[string]any{"errors": errs}}},
		}, errors.New("JSON Error(1002): CLI command 2 of 2 '" + cmd + "' failed: invalid command")
	}
	return &goeapi.JSONRPCResponse{Result: []map[string]any{{}, r.result}}, nil
}
func (f *fakeConn) SetTimeout(uint32)        {}
func (f *fakeConn) SetDisableKeepAlive(bool) {}
func (f *fakeConn) Error() error             { return nil }

func fakeEos(replies map[string]fakeReply) (*Eos, *fakeConn) {
	conn := &fakeConn{replies: replies}
	node := &goeapi.Node{}
	node.SetConnection(conn)
	return NewEos(node), conn
}

func TestSnmpChassisID(t *testing.T) {
	tests := []struct {
		name       string
		replies    map[string]fakeReply
		configured string
		want       string
		wantErr    string
	}{
		{
			// Synthetic: the `chassisId` key is the one the JSON form of the
			// command answers with; the value is the serial-number default.
			name: "json, chassis-id unset",
			replies: map[string]fakeReply{
				"json " + snmpChassisCmd: {result: map[string]any{"chassisId": "JPE12345678"}},
			},
			want: "JPE12345678",
		},
		{
			// Synthetic: a configured identifier is what the device reports.
			name: "json, chassis-id configured",
			replies: map[string]fakeReply{
				"json " + snmpChassisCmd: {result: map[string]any{"chassisId": "rack-12-leaf-3"}},
			},
			configured: "rack-12-leaf-3",
			want:       "rack-12-leaf-3",
		},
		{
			// Measured: cEOS 4.33.8M, from issue #12620. The text output with
			// chassis-id unset; the serial number stands in for the redacted one.
			name: "text, chassis-id unset",
			replies: map[string]fakeReply{
				"json " + snmpChassisCmd: {errors: []string{"Command not converted to JSON"}},
				"text " + snmpChassisCmd: {result: map[string]any{"output": "Chassis: JPE12345678\n"}},
			},
			want: "JPE12345678",
		},
		{
			// Synthetic: an empty JSON answer is read again as text.
			name: "json empty, text answers",
			replies: map[string]fakeReply{
				"json " + snmpChassisCmd: {result: map[string]any{}},
				"text " + snmpChassisCmd: {result: map[string]any{"output": "Chassis: rack 12 leaf 3\n"}},
			},
			want: "rack 12 leaf 3",
		},
		{
			// Synthetic: a device without the command, chassis-id configured.
			name:       "command unavailable, configured",
			replies:    map[string]fakeReply{},
			configured: "rack-12-leaf-3",
			want:       "rack-12-leaf-3",
		},
		{
			// Synthetic: a device without the command, chassis-id unset,
			// reports the serial number from show version.
			name: "command unavailable, serial fallback",
			replies: map[string]fakeReply{
				"json show version": {result: map[string]any{"serialNumber": "JPE12345678"}},
			},
			want: "JPE12345678",
		},
		{
			// Synthetic: a refusal that is not a missing command, such as
			// command authorization, is an error and never an empty id.
			name: "command refused",
			replies: map[string]fakeReply{
				"json " + snmpChassisCmd: {errors: []string{"Authorization denied for command 'show snmp v2-mib chassis'"}},
				"text " + snmpChassisCmd: {errors: []string{"Authorization denied for command 'show snmp v2-mib chassis'"}},
			},
			configured: "rack-12-leaf-3",
			wantErr:    "Authorization denied",
		},
		{
			// Synthetic: text output without a Chassis line.
			name: "text without chassis line",
			replies: map[string]fakeReply{
				"json " + snmpChassisCmd: {result: map[string]any{}},
				"text " + snmpChassisCmd: {result: map[string]any{"output": "\n"}},
			},
			wantErr: "no chassis identifier",
		},
		{
			// Synthetic: the serial fallback fails too.
			name:    "command unavailable, show version fails",
			replies: map[string]fakeReply{},
			wantErr: "serial number",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e, _ := fakeEos(tc.replies)
			got, err := e.SnmpChassisID(tc.configured)
			if tc.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErr)
				assert.Empty(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestSnmpChassisID_PrefersDevice(t *testing.T) {
	// Synthetic: when the device answers, show version is never consulted.
	e, conn := fakeEos(map[string]fakeReply{
		"json " + snmpChassisCmd: {result: map[string]any{"chassisId": "JPE12345678"}},
	})
	_, err := e.SnmpChassisID("")
	require.NoError(t, err)
	assert.Equal(t, []string{"json " + snmpChassisCmd}, conn.asked)
}

func TestParseSnmpChassis(t *testing.T) {
	// Measured: cEOS 4.33.8M, from issue #12620 (serial redacted there).
	id, ok := ParseSnmpChassis("Chassis: JPE12345678\n")
	assert.True(t, ok)
	assert.Equal(t, "JPE12345678", id)

	// Synthetic: no Chassis line, or an empty one.
	_, ok = ParseSnmpChassis("")
	assert.False(t, ok)
	_, ok = ParseSnmpChassis("Chassis:   \n")
	assert.False(t, ok)
}
