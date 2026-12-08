// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package models

import (
	"encoding/json"
	"sort"
)

// InferenceEndpoint is one entry of the Inference Endpoints v2 list
// (EndpointWithStatus in the Endpoints OpenAPI document). The API names an
// endpoint by its namespace and name and returns no separate id. The deployed
// model and the runtime state are nested objects.
type InferenceEndpoint struct {
	Name string `json:"name"`
	// Type is public, authenticated, or private.
	Type                 string                         `json:"type"`
	Model                InferenceEndpointModel         `json:"model"`
	Status               InferenceEndpointState         `json:"status"`
	Provider             InferenceEndpointProvider      `json:"provider"`
	Compute              InferenceEndpointCompute       `json:"compute"`
	ExperimentalFeatures *InferenceEndpointExperimental `json:"experimentalFeatures"`
	Tags                 []string                       `json:"tags"`
}

// InferenceEndpointExperimental holds the endpoint's experimental features.
// CacheHTTPResponses serves repeated identical requests from a cache.
type InferenceEndpointExperimental struct {
	CacheHTTPResponses *bool `json:"cacheHttpResponses"`
}

type InferenceEndpointModel struct {
	Repository string `json:"repository"`
	Framework  string `json:"framework"`
	// Revision is null when the endpoint follows the default branch.
	Revision *string `json:"revision"`
	// Secrets keeps the names of the secret environment variables only.
	Secrets SecretNames `json:"secrets"`
	// Task is the inference task the endpoint serves, such as
	// text-generation.
	Task  string                 `json:"task"`
	Image InferenceEndpointImage `json:"image"`
	// Env is not decoded: it holds the values of the environment variables.
}

// InferenceEndpointImage is the container the endpoint runs. The API sends a
// union keyed by the kind of container ({"tgi": {...}}, {"vLLM": {...}},
// {"custom": {...}}); Type keeps the key and URL the image URL inside it. A
// custom container can also carry registry credentials, which are never
// decoded.
type InferenceEndpointImage struct {
	Type string
	URL  string
}

func (img *InferenceEndpointImage) UnmarshalJSON(data []byte) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil {
		return err
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return nil
	}
	// The union holds exactly one key; sorting keeps the choice stable should
	// the API ever send more.
	sort.Strings(keys)
	img.Type = keys[0]
	var container struct {
		URL string `json:"url"`
	}
	// A container without an object body (null) still names its kind.
	if err := json.Unmarshal(m[keys[0]], &container); err == nil {
		img.URL = container.URL
	}
	return nil
}

type InferenceEndpointProvider struct {
	Vendor string `json:"vendor"`
	Region string `json:"region"`
}

type InferenceEndpointCompute struct {
	// Accelerator is cpu, gpu, neuron, or zero_gpu.
	Accelerator  string                   `json:"accelerator"`
	InstanceType string                   `json:"instanceType"`
	InstanceSize string                   `json:"instanceSize"`
	Scaling      InferenceEndpointScaling `json:"scaling"`
}

type InferenceEndpointScaling struct {
	MinReplica *int64 `json:"minReplica"`
	MaxReplica *int64 `json:"maxReplica"`
	// ScaleToZeroTimeout is the idle period in minutes before the endpoint
	// scales to zero. It applies only when MinReplica is zero.
	ScaleToZeroTimeout *int64          `json:"scaleToZeroTimeout"`
	Measure            *ScalingMeasure `json:"measure"`
}

// ScalingMeasure is the metric autoscaling follows. The API sends a union
// keyed by the metric ({"hardwareUsage": 80}, {"pendingRequests": 10}, or
// {"inferenceLoad": {"kvCacheUsage": 80, "requestsWaiting": 5}}). Metric keeps
// the key; Threshold is the number for the metrics that take one, and nil for
// inferenceLoad, whose targets are an object.
type ScalingMeasure struct {
	Metric    string
	Threshold *float64
}

func (m *ScalingMeasure) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return nil
	}
	sort.Strings(keys)
	m.Metric = keys[0]
	var n float64
	if err := json.Unmarshal(raw[keys[0]], &n); err == nil {
		m.Threshold = &n
	}
	return nil
}

type InferenceEndpointState struct {
	State     string `json:"state"`
	URL       string `json:"url"`
	CreatedAt string `json:"createdAt"`
	UpdatedAt string `json:"updatedAt"`
	// LastUsedAt is null on an endpoint that has never been active.
	LastUsedAt *string                  `json:"lastUsedAt"`
	CreatedBy  InferenceEndpointAccount `json:"createdBy"`
	UpdatedBy  InferenceEndpointAccount `json:"updatedBy"`
	// Private is set on a private endpoint.
	Private *InferenceEndpointPrivateStatus `json:"private"`
}

// InferenceEndpointPrivateStatus names the VPC endpoint service a private
// endpoint is reached through (AWS PrivateLink). ServiceName is null until the
// service is provisioned.
type InferenceEndpointPrivateStatus struct {
	ServiceName *string `json:"serviceName"`
}

type InferenceEndpointAccount struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// SecretNames decodes a map of secret environment variables into its sorted
// keys. The values are discarded during decoding so they are never held.
// Nil when the field was absent or null.
type SecretNames []string

func (s *SecretNames) UnmarshalJSON(data []byte) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil {
		return err
	}
	if m == nil {
		*s = nil
		return nil
	}
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	*s = names
	return nil
}

// InferenceEndpointList is one page of the list. NextCursor is null on the
// last page.
type InferenceEndpointList struct {
	Endpoints  []InferenceEndpoint `json:"items"`
	NextCursor *string             `json:"nextCursor"`
}
