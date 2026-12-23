// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"strconv"
	"strings"

	"github.com/gopcua/opcua"
	"github.com/gopcua/opcua/errors"
	"github.com/gopcua/opcua/id"
	"github.com/gopcua/opcua/ua"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/opcua/connection"
)

type nodeMeta struct {
	NodeID      *ua.NodeID
	NodeClass   ua.NodeClass
	BrowseName  string
	Description string
	// AccessLevel is nil when the server refused to report it.
	AccessLevel *ua.AccessLevelType
	DataType    string
	Unit        *string
	Min         *string
	Max         *string
	Components  []*nodeRef
	Organizes   []*nodeRef
	Properties  []*nodeRef
}

// nodeRef is a node another node refers to. The reference carries the name and
// class of its target, so they are known even when the target's own attributes
// cannot be read.
type nodeRef struct {
	id         *ua.NodeID
	browseName *ua.QualifiedName
	nodeClass  ua.NodeClass
}

// fetchReferencedNode reads the node a reference points to. It returns nil when
// the server has no such node: an address space may hold references whose
// target is gone or was never there.
func fetchReferencedNode(ctx context.Context, client *opcua.Client, ref *nodeRef) (*nodeMeta, error) {
	def, err := fetchNodeInfo(ctx, client, ref.id)
	switch {
	case err == nil:
		return def, nil
	case errors.Is(err, ua.StatusBadNodeIDUnknown):
		return nil, nil
	case isAccessRefused(err):
		def = &nodeMeta{NodeID: ref.id, NodeClass: ref.nodeClass}
		if ref.browseName != nil {
			def.BrowseName = ref.browseName.Name
		}
		return def, nil
	}
	return nil, err
}

// isAccessRefused reports whether the server knows the node or attribute and
// does not let this session read it.
func isAccessRefused(err error) bool {
	return errors.Is(err, ua.StatusBadUserAccessDenied) ||
		errors.Is(err, ua.StatusBadNotReadable) ||
		errors.Is(err, ua.StatusBadSecurityModeInsufficient)
}

func fetchNodeInfo(ctx context.Context, client *opcua.Client, nodeID *ua.NodeID) (*nodeMeta, error) {
	n := client.Node(nodeID)
	attrs, err := n.Attributes(ctx, ua.AttributeIDNodeClass, ua.AttributeIDBrowseName, ua.AttributeIDDescription, ua.AttributeIDAccessLevel, ua.AttributeIDDataType)
	if err != nil {
		return nil, err
	}

	def, err := nodeMetaFromAttributes(nodeID, attrs)
	if err != nil {
		return nil, err
	}

	if def.Components, err = fetchReferences(ctx, n, id.HasComponent); err != nil {
		return nil, err
	}
	if def.Organizes, err = fetchReferences(ctx, n, id.Organizes); err != nil {
		return nil, err
	}
	if def.Properties, err = fetchReferences(ctx, n, id.HasProperty); err != nil {
		return nil, err
	}

	for _, prop := range def.Properties {
		if prop.browseName == nil || prop.browseName.NamespaceIndex != 0 {
			continue
		}
		switch prop.browseName.Name {
		case "EURange", "EngineeringUnits":
			value, err := client.Node(prop.id).Value(ctx)
			if err != nil {
				if errors.Is(err, ua.StatusBadNodeIDUnknown) || isAccessRefused(err) {
					continue
				}
				return nil, err
			}
			def.applyAnalogProperty(value)
		}
	}
	return def, nil
}

// fetchReferences returns the nodes n refers to with a type of reference.
// References into another server are left out, since this session cannot read
// their targets.
func fetchReferences(ctx context.Context, n *opcua.Node, refType uint32) ([]*nodeRef, error) {
	refs, err := n.References(ctx, refType, ua.BrowseDirectionForward, ua.NodeClassAll, true)
	if err != nil {
		return nil, err
	}
	res := make([]*nodeRef, 0, len(refs))
	for _, ref := range refs {
		if ref == nil || ref.NodeID == nil || ref.NodeID.NodeID == nil || ref.NodeID.ServerIndex != 0 {
			continue
		}
		res = append(res, &nodeRef{
			id:         ua.NewNodeIDFromExpandedNodeID(ref.NodeID),
			browseName: ref.BrowseName,
			nodeClass:  ref.NodeClass,
		})
	}
	return res, nil
}

// nodeMetaFromAttributes reads the node class, browse name, description, access
// level and data type attributes, in that order.
func nodeMetaFromAttributes(nodeID *ua.NodeID, attrs []*ua.DataValue) (*nodeMeta, error) {
	if len(attrs) != 5 {
		return nil, errors.Errorf("expected 5 attributes of node %s, got %d", nodeID, len(attrs))
	}
	def := &nodeMeta{NodeID: nodeID}

	// value returns an attribute, or nil when the node does not have it or
	// this session may not read it.
	value := func(attr *ua.DataValue) (v *ua.Variant, refused bool, err error) {
		switch {
		case attr.Status == ua.StatusOK:
			return attr.Value, false, nil
		case attr.Status == ua.StatusBadAttributeIDInvalid:
			return nil, false, nil
		case isAccessRefused(attr.Status):
			return nil, true, nil
		}
		return nil, false, attr.Status
	}

	for _, attr := range attrs[:2] {
		if attr.Status != ua.StatusOK {
			return nil, attr.Status
		}
	}
	if attrs[0].Value != nil {
		def.NodeClass = ua.NodeClass(attrs[0].Value.Int())
	}
	if attrs[1].Value != nil {
		def.BrowseName = attrs[1].Value.String()
	}

	description, _, err := value(attrs[2])
	if err != nil {
		return nil, err
	}
	if description != nil {
		def.Description = description.String()
	}

	accessLevel, refused, err := value(attrs[3])
	if err != nil {
		return nil, err
	}
	if !refused {
		level := ua.AccessLevelTypeNone
		if accessLevel != nil {
			// The attribute is a Byte, which Variant.Int reads as 0.
			level = ua.AccessLevelType(accessLevel.Uint())
		}
		def.AccessLevel = &level
	}

	dataType, _, err := value(attrs[4])
	if err != nil {
		return nil, err
	}
	if dataType != nil {
		def.DataType = dataTypeName(dataType.NodeID())
	}
	return def, nil
}

// dataTypeName maps the built-in data types to language-neutral names. Any
// other type is reported by its node ID. The built-in types are defined in
// namespace 0; the same number in another namespace is an unrelated type.
func dataTypeName(nodeID *ua.NodeID) string {
	if nodeID == nil {
		return ""
	}
	if nodeID.Namespace() == 0 {
		switch nodeID.IntID() {
		case id.DateTime, id.UtcTime:
			return "time.Time"
		case id.Boolean:
			return "bool"
		case id.SByte:
			return "int8"
		case id.Int16:
			return "int16"
		case id.Int32:
			return "int32"
		case id.Byte:
			return "byte"
		case id.UInt16:
			return "uint16"
		case id.UInt32:
			return "uint32"
		case id.String:
			return "string"
		case id.Float:
			return "float32"
		case id.Double:
			return "float64"
		}
	}
	return nodeID.String()
}

// applyAnalogProperty takes the bounds or the unit of a node from the value of
// its EURange or EngineeringUnits property.
func (m *nodeMeta) applyAnalogProperty(value *ua.Variant) {
	if value == nil {
		return
	}
	object, ok := value.Value().(*ua.ExtensionObject)
	if !ok || object == nil {
		return
	}
	switch v := object.Value.(type) {
	case *ua.Range:
		low := strconv.FormatFloat(v.Low, 'f', -1, 64)
		high := strconv.FormatFloat(v.High, 'f', -1, 64)
		m.Min, m.Max = &low, &high
	case *ua.EUInformation:
		if v.DisplayName != nil && v.DisplayName.Text != "" {
			m.Unit = &v.DisplayName.Text
		}
	}
}

// accessLevelName renders an access level as its enabled bits joined with "|".
// The generated String() only knows single bits.
func accessLevelName(level ua.AccessLevelType) string {
	if level == ua.AccessLevelTypeNone {
		return level.String()
	}
	names := []string{}
	for bit := ua.AccessLevelType(1); bit != 0; bit <<= 1 {
		if level&bit != 0 {
			names = append(names, bit.String())
		}
	}
	return strings.Join(names, "|")
}

func newMqlOpcuaNodeResource(runtime *plugin.Runtime, ndef *nodeMeta) (*mqlOpcuaNode, error) {
	accessLevel, writeable := llx.NilData, llx.NilData
	if ndef.AccessLevel != nil {
		accessLevel = llx.StringData(accessLevelName(*ndef.AccessLevel))
		writeable = llx.BoolData(*ndef.AccessLevel&ua.AccessLevelTypeCurrentWrite != 0)
	}
	res, err := CreateResource(runtime, "opcua.node", map[string]*llx.RawData{
		"id":          llx.StringData(ndef.NodeID.String()),
		"name":        llx.StringData(ndef.BrowseName),
		"class":       llx.StringData(ndef.NodeClass.String()),
		"description": llx.StringData(ndef.Description),
		"writeable":   writeable,
		"dataType":    llx.StringData(ndef.DataType),
		"min":         llx.StringDataPtr(ndef.Min),
		"max":         llx.StringDataPtr(ndef.Max),
		"unit":        llx.StringDataPtr(ndef.Unit),
		"accessLevel": accessLevel,
	})
	if err != nil {
		return nil, err
	}

	r := res.(*mqlOpcuaNode)
	r.object = ndef
	return r, nil
}

type mqlOpcuaNodeInternal struct {
	object *nodeMeta
}

func (o *mqlOpcuaNode) id() (string, error) {
	return "opcua.node/" + o.Id.Data, o.Id.Error
}

func (o *mqlOpcuaNode) namespace() (*mqlOpcuaNamespace, error) {
	nodeDef := o.object
	if nodeDef == nil {
		return nil, errors.New("could not fetch properties")
	}

	obj, err := CreateResource(o.MqlRuntime, "opcua", nil)
	if err != nil {
		return nil, err
	}
	mqlOpcua := obj.(*mqlOpcua)

	namespaces := mqlOpcua.GetNamespaces()
	if namespaces.Error != nil {
		return nil, namespaces.Error
	}

	index := int(nodeDef.NodeID.Namespace())
	if index >= len(namespaces.Data) {
		return nil, errors.Errorf("node %s is in namespace %d, which the server does not list", nodeDef.NodeID, index)
	}
	return namespaces.Data[index].(*mqlOpcuaNamespace), nil
}

func (o *mqlOpcuaNode) properties() ([]any, error) {
	return o.referencedNodes(func(def *nodeMeta) []*nodeRef { return def.Properties })
}

func (o *mqlOpcuaNode) components() ([]any, error) {
	return o.referencedNodes(func(def *nodeMeta) []*nodeRef { return def.Components })
}

func (o *mqlOpcuaNode) organizes() ([]any, error) {
	return o.referencedNodes(func(def *nodeMeta) []*nodeRef { return def.Organizes })
}

func (o *mqlOpcuaNode) referencedNodes(refs func(*nodeMeta) []*nodeRef) ([]any, error) {
	if o.object == nil {
		return nil, errors.New("could not fetch properties")
	}

	conn := o.MqlRuntime.Connection.(*connection.OpcuaConnection)
	ctx := context.Background()
	results := []any{}
	for _, ref := range refs(o.object) {
		def, err := fetchReferencedNode(ctx, conn.Client(), ref)
		if err != nil {
			return nil, err
		}
		if def == nil {
			continue
		}
		r, err := newMqlOpcuaNodeResource(o.MqlRuntime, def)
		if err != nil {
			return nil, err
		}
		results = append(results, r)
	}
	return results, nil
}
