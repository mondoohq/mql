// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/gopcua/opcua/ua"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func variableAttributes(accessLevel *ua.DataValue, dataType *ua.NodeID) []*ua.DataValue {
	return []*ua.DataValue{
		{Value: ua.MustVariant(int32(ua.NodeClassVariable))},
		{Value: ua.MustVariant(&ua.QualifiedName{NamespaceIndex: 8, Name: "Int16"})},
		{Status: ua.StatusBadAttributeIDInvalid},
		accessLevel,
		{Value: ua.MustVariant(dataType)},
	}
}

func TestNodeMetaFromAttributes(t *testing.T) {
	nodeID := ua.NewStringNodeID(8, "NodeIds_Int16String")
	int16Type := ua.NewNumericNodeID(0, 4)

	// Measured: ns=8;s=NodeIds_Int16String on opc-plc 2.16.3, 2026-12-23. The
	// access level is a Byte holding CurrentRead and CurrentWrite.
	t.Run("writable variable", func(t *testing.T) {
		def, err := nodeMetaFromAttributes(nodeID, variableAttributes(&ua.DataValue{Value: ua.MustVariant(byte(3))}, int16Type))
		require.NoError(t, err)
		require.NotNil(t, def.AccessLevel)
		assert.Equal(t, ua.AccessLevelTypeCurrentRead|ua.AccessLevelTypeCurrentWrite, *def.AccessLevel)
		assert.Equal(t, ua.NodeClassVariable, def.NodeClass)
		assert.Equal(t, "Int16", def.BrowseName)
		assert.Equal(t, "int16", def.DataType)
	})

	// Measured: an object on the same server has no access level attribute.
	t.Run("no access level", func(t *testing.T) {
		def, err := nodeMetaFromAttributes(nodeID, variableAttributes(&ua.DataValue{Status: ua.StatusBadAttributeIDInvalid}, int16Type))
		require.NoError(t, err)
		require.NotNil(t, def.AccessLevel)
		assert.Equal(t, ua.AccessLevelTypeNone, *def.AccessLevel)
	})

	// Synthetic: a server refusing one attribute; no target showed this.
	t.Run("refused access level", func(t *testing.T) {
		def, err := nodeMetaFromAttributes(nodeID, variableAttributes(&ua.DataValue{Status: ua.StatusBadUserAccessDenied}, int16Type))
		require.NoError(t, err)
		assert.Nil(t, def.AccessLevel)
	})

	// Synthetic: a failure that is no refusal; no target showed this.
	t.Run("failed access level", func(t *testing.T) {
		_, err := nodeMetaFromAttributes(nodeID, variableAttributes(&ua.DataValue{Status: ua.StatusBadInternalError}, int16Type))
		assert.ErrorIs(t, err, ua.StatusBadInternalError)
	})
}

// Synthetic: a custom data type whose number is also that of a built-in type.
func TestDataTypeName(t *testing.T) {
	assert.Equal(t, "int32", dataTypeName(ua.NewNumericNodeID(0, 6)))
	assert.Equal(t, "ns=4;i=6", dataTypeName(ua.NewNumericNodeID(4, 6)))
	assert.Equal(t, "i=21", dataTypeName(ua.NewNumericNodeID(0, 21)))
	assert.Empty(t, dataTypeName(nil))
}

// Measured: the first four values are on opc-plc 2.16.3, 2026-12-23.
// Synthetic: the last one.
func TestAccessLevelName(t *testing.T) {
	assert.Equal(t, "AccessLevelTypeNone", accessLevelName(0))
	assert.Equal(t, "AccessLevelTypeCurrentRead", accessLevelName(1))
	assert.Equal(t, "AccessLevelTypeCurrentRead|AccessLevelTypeCurrentWrite", accessLevelName(3))
	assert.Equal(t, "AccessLevelTypeCurrentRead|AccessLevelTypeHistoryRead", accessLevelName(5))
	assert.Equal(t, "AccessLevelTypeCurrentWrite|AccessLevelTypeTimestampWrite", accessLevelName(66))
}

func TestApplyAnalogProperty(t *testing.T) {
	// Measured: ns=8;s=DataAccess_AnalogType_Byte on opc-plc 2.16.3,
	// 2026-12-23.
	t.Run("range and unit", func(t *testing.T) {
		var def nodeMeta
		def.applyAnalogProperty(ua.MustVariant(ua.NewExtensionObject(&ua.Range{Low: 0, High: 100})))
		def.applyAnalogProperty(ua.MustVariant(ua.NewExtensionObject(&ua.EUInformation{DisplayName: ua.NewLocalizedText("mV")})))
		require.NotNil(t, def.Min)
		require.NotNil(t, def.Max)
		require.NotNil(t, def.Unit)
		assert.Equal(t, "0", *def.Min)
		assert.Equal(t, "100", *def.Max)
		assert.Equal(t, "mV", *def.Unit)
	})

	// Synthetic: properties without a usable value; no target showed this.
	t.Run("no value", func(t *testing.T) {
		var def nodeMeta
		def.applyAnalogProperty(nil)
		def.applyAnalogProperty(ua.MustVariant(int32(1)))
		def.applyAnalogProperty(ua.MustVariant(ua.NewExtensionObject(&ua.EUInformation{})))
		assert.Nil(t, def.Min)
		assert.Nil(t, def.Max)
		assert.Nil(t, def.Unit)
	})
}
