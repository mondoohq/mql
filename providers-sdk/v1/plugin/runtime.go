// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package plugin

import (
	"errors"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/upstream"
	"go.mondoo.com/mql/types"
	"go.mondoo.com/mql/utils/syncx"
)

type Runtime struct {
	Connection     Connection
	Resources      Resources[Resource]
	Callback       ProviderCallback
	HasRecording   bool
	CreateResource CreateNamedResource
	NewResource    NewResource
	GetData        GetData
	SetData        SetData
	Upstream       *upstream.UpstreamClient
	// FindResource, when set, finds a resource of this runtime by its type
	// and id when it has not been created yet. A provider sets it for a
	// resource that another asset can name by id: a relationship stored on
	// another asset names the resource it points at by type and id, and a
	// query that follows it asks for that resource by id alone. Nil means
	// no resource can be found that way.
	FindResource FindResource
}

func NewRuntime(
	conn Connection,
	callback ProviderCallback,
	hasRecording bool,
	createResource CreateNamedResource,
	newResource NewResource,
	getData GetData,
	setData SetData,
	upstream *upstream.UpstreamClient,
) *Runtime {
	return &Runtime{
		Connection:     conn,
		Resources:      &syncx.Map[Resource]{},
		Callback:       callback,
		HasRecording:   hasRecording,
		CreateResource: createResource,
		NewResource:    newResource,
		GetData:        getData,
		SetData:        setData,
		Upstream:       upstream,
	}
}

type (
	CreateNamedResource func(runtime *Runtime, name string, args map[string]*llx.RawData) (Resource, error)
	NewResource         func(runtime *Runtime, name string, args map[string]*llx.RawData) (Resource, error)
	GetData             func(resource Resource, field string, args map[string]*llx.RawData) *DataRes
	SetData             func(resource Resource, field string, val *llx.RawData) error
	// FindResource returns the resource of the given type and id, or nil
	// and no error when this runtime has no such resource.
	FindResource func(runtime *Runtime, name string, id string) (Resource, error)
)

type Resource interface {
	MqlID() string
	MqlName() string
}

func (r *Runtime) ResourceFromRecording(name string, id string) (map[string]*llx.RawData, error) {
	data, err := r.Callback.GetRecording(&DataReq{
		Resource:   name,
		ResourceId: id,
	})
	if err != nil || data == nil {
		return nil, err
	}

	// We don't want resources at this stage, because they have to be requested and
	// initialized recursively. Instead callers can request these fields from the
	// recording and initialize them.
	// TODO: we could use the provided information for a later request.
	for k, v := range data.Fields {
		if types.Type(v.Data.Type).ContainsResource() {
			delete(data.Fields, k)
		}
	}

	return ProtoArgsToRawDataArgs(data.Fields)
}

// FieldResourceFromRecording loads a field which is a resource from a recording.
// These are not immediately initialized when the recording is loaded, to avoid
// having to recursively initialize too many things that won't be used. Once
// it's time, this function is called to initialize the resource.
func (r *Runtime) FieldResourceFromRecording(resource string, id string, field string) (*llx.RawData, error) {
	data, err := r.Callback.GetRecording(&DataReq{
		Resource:   resource,
		ResourceId: id,
		Field:      field,
	})
	if err != nil || data == nil {
		return nil, err
	}

	fieldObj, ok := data.Fields[field]
	if !ok {
		return nil, nil
	}

	raw := fieldObj.RawData()
	raw.Value, err = r.initResourcesFromRecording(raw.Value, raw.Type)
	return raw, err
}

func (r *Runtime) initResourcesFromRecording(val any, typ types.Type) (any, error) {
	switch {
	case typ.IsArray():
		arr := val.([]any)
		ct := typ.Child()
		var err error
		for i := range arr {
			arr[i], err = r.initResourcesFromRecording(arr[i], ct)
			if err != nil {
				return nil, err
			}
		}
		return arr, nil

	case typ.IsMap():
		m := val.(map[string]any)
		ct := typ.Child()
		var err error
		for k, v := range m {
			m[k], err = r.initResourcesFromRecording(v, ct)
			if err != nil {
				return nil, err
			}
		}
		return m, nil

	case typ.IsResource():
		// It has to be a mock resource if we loaded it from recording.
		// We also do this as a kind of safety check (instead of using the interface)
		resource := val.(*llx.MockResource)
		args, err := r.ResourceFromRecording(resource.Name, resource.ID)
		if err != nil {
			return nil, err
		}

		return r.CreateResource(r, resource.Name, args)

	default:
		return val, nil
	}
}

func (r *Runtime) CreateSharedResource(resource string, args map[string]*llx.RawData) (Resource, error) {
	pargs, err := RawDataArgsToPrimitiveArgs(args)
	if err != nil {
		return nil, err
	}

	res, err := r.Callback.GetData(&DataReq{
		Resource: resource,
		Args:     pargs,
	})
	if err != nil {
		return nil, err
	}

	if res.Error != "" {
		return nil, llx.ErrorFromDetail(res.Error, res.ErrorDetail)
	}
	raw := res.Data.RawData()
	if !raw.Type.IsResource() {
		return nil, errors.New("failed to create shared resource '" + resource + "' (non-resource return)")
	}
	return raw.Value.(Resource), nil
}

func (r *Runtime) GetSharedData(resource string, resourceID string, field string) (*llx.RawData, error) {
	res, err := r.Callback.GetData(&DataReq{
		Resource:   resource,
		ResourceId: resourceID,
		Field:      field,
	})
	if err != nil {
		return nil, err
	}

	if res.Error != "" {
		return nil, llx.ErrorFromDetail(res.Error, res.ErrorDetail)
	}
	return res.Data.RawData().WithCoverageGaps(llx.CoverageGapsFromProto(res.CoverageGaps)), nil
}

type TValue[T any] struct {
	Data  T
	State State
	Error error
	// CoverageGaps are the parts of Data that could not be read (ADR 046 §8).
	// The field is set and Error stays nil: code that reads a sibling field and
	// checks Error keeps the data, which is what makes the result partial
	// rather than failed.
	CoverageGaps []*llx.Error
}

func (x *TValue[T]) ToDataRes(typ types.Type) *DataRes {
	if !x.IsSet() {
		return &DataRes{}
	}
	if x.IsNull() {
		if related, ok := errors.AsType[*relatedSourcesErr](x.Error); ok {
			return &DataRes{
				Data:           &llx.Primitive{Type: string(types.Nil)},
				RelatedSources: related.sourceType,
			}
		}
		if x.Error != nil {
			return &DataRes{
				Error:       x.Error.Error(),
				ErrorDetail: llx.ErrorDetailOf(x.Error),
				Data:        &llx.Primitive{Type: string(typ)},
			}
		}

		return &DataRes{
			Data:         &llx.Primitive{Type: string(types.Nil)},
			CoverageGaps: llx.CoverageGapsToProto(x.CoverageGaps),
		}
	}
	raw := llx.RawData{Type: typ, Value: x.Data, Error: x.Error, CoverageGaps: x.CoverageGaps}
	res := raw.Result()
	return &DataRes{Data: res.Data, Error: res.Error, ErrorDetail: res.ErrorDetail, CoverageGaps: res.CoverageGaps}
}

func PrimitiveToTValue[T any](p *llx.Primitive) TValue[T] {
	raw := p.RawData()
	if raw.Value == nil {
		return TValue[T]{State: StateIsNull}
	}
	return TValue[T]{Data: raw.Value.(T), State: StateIsSet}
}

// RawToTValue converts a raw (any) value into a typed value
// and returns true if the type was correct.
func RawToTValue[T any](value any, err error) (TValue[T], bool) {
	if value == nil {
		return TValue[T]{State: StateIsNull | StateIsSet, Error: err}, true
	}

	tv, ok := value.(T)
	if !ok {
		return TValue[T]{}, false
	}

	return TValue[T]{Data: tv, State: StateIsSet, Error: err}, true
}

type State byte

type notReady struct{}

func (n notReady) Error() string {
	return "NotReady"
}

var NotReady = notReady{}

func (x *TValue[T]) IsSet() bool {
	return x.State&StateIsSet != 0
}

func (x *TValue[T]) IsNull() bool {
	return x.State&StateIsNull != 0
}

const (
	StateIsSet State = 0x1 << iota
	StateIsNull
)

func GetOrCompute[T any](cached *TValue[T], compute func() (T, error)) *TValue[T] {
	if cached.IsSet() {
		return cached
	}

	x, err := compute()

	// A partial result is not a failure: the value is kept and the parts that
	// could not be read ride beside it (ADR 046 §8).
	gaps, partial := llx.CoverageGapsOf(err)
	if partial {
		err = nil
	}

	if err != nil {
		res := &TValue[T]{Data: x, Error: err}
		if err != NotReady {
			res.State = StateIsSet | StateIsNull
			(*cached) = *res
		}
		return res
	}

	// this only happens if the function set the field proactively, in which
	// case we grab the value from the cached entry for consistency
	if cached.IsSet() {
		if partial {
			cached.CoverageGaps = llx.UnionCoverageGaps(cached.CoverageGaps, gaps)
		}
		return cached
	}

	(*cached) = TValue[T]{Data: x, State: StateIsSet, CoverageGaps: gaps}
	return cached
}

func PrimitiveArgsToRawDataArgs(pargs map[string]*llx.Primitive, runtime *Runtime) map[string]*llx.RawData {
	res := make(map[string]*llx.RawData, len(pargs))
	for k, v := range pargs {
		// If it's an internal resource to this runtime, we need to look it up,
		// since we are only handed references to resources, never the native
		// resources themselves. Resources must exist before referencing them.
		if typ := types.Type(v.Type); typ.IsResource() {
			name := typ.ResourceName()
			id := string(v.Value)
			resource, _ := runtime.Resources.Get(name + "\x00" + id)
			if resource != nil {
				res[k] = llx.ResourceData(resource, name)
				continue
			}
			// If it's not an internal resource, we can only reference it vv
		}

		res[k] = v.RawData()
	}
	return res
}

func RawDataArgsToPrimitiveArgs(pargs map[string]*llx.RawData) (map[string]*llx.Primitive, error) {
	res := make(map[string]*llx.Primitive, len(pargs))
	for k, v := range pargs {
		vr := v.Result()
		if vr.Error != "" {
			return nil, errors.New("failed to serialize, error in raw data '" + k + "'")
		}

		res[k] = vr.Data
	}
	return res, nil
}

func ProtoArgsToRawDataArgs(pargs map[string]*llx.Result) (map[string]*llx.RawData, error) {
	res := make(map[string]*llx.RawData, len(pargs))
	var err error
	for k, v := range pargs {
		res[k] = v.RawData()
	}

	return res, err
}

// ResolveResourceArgs replaces any resource references in args (which come in
// as *llx.MockResource after Primitive deserialization) with the actual
// resource instances from the runtime's resource cache. This is needed after
// ProtoArgsToRawDataArgs when args will be passed to generated setters that
// expect typed resource pointers (e.g., *mqlFile) rather than MockResource.
func ResolveResourceArgs(args map[string]*llx.RawData, runtime *Runtime) {
	if runtime == nil {
		return
	}
	for k, v := range args {
		if v == nil {
			continue
		}
		if !types.Type(v.Type).IsResource() {
			continue
		}
		mock, ok := v.Value.(*llx.MockResource)
		if !ok || mock == nil {
			continue
		}
		res, ok := runtime.Resources.Get(mock.Name + "\x00" + mock.ID)
		if !ok {
			// The MockResource stays in place, and the generated setter for a
			// resource-typed field rejects it, so this surfaces downstream as a
			// SetData type mismatch naming the field's owner rather than the
			// reference that could not be resolved. Log the reference itself so
			// the two can be connected.
			log.Debug().
				Str("field", k).
				Str("resource", mock.Name).
				Str("id", mock.ID).
				Msg("plugin> resource reference is not in the runtime cache, leaving it unresolved")
			continue
		}
		args[k] = llx.ResourceData(res, mock.Name)
	}
}

func NonErrorArgs(pargs map[string]*llx.RawData) map[string]*llx.RawData {
	if len(pargs) == 0 {
		return map[string]*llx.RawData{}
	}

	res := map[string]*llx.RawData{}
	for k, v := range pargs {
		if v.Error != nil {
			continue
		}
		res[k] = v
	}
	return res
}
