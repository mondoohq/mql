// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package plugin

// A relationship read from its target end (ADR 030, ADR 031).
//
// A relationship is stored on the asset it starts from, and names the
// resource on another asset it points at. A field of that target resource can
// list the resources that point at it, but the records that say so are on the
// other assets, which a provider connected to the target asset cannot see.
// Only the host can read them. So the field's implementation asks the host to
// answer it, by naming the resource type the relationship starts from: each
// pair of resource types carries at most one relationship, so the pair
// identifies it.

// RelatedSources answers a field with the resources of type sourceType, on
// other assets, whose stored relationship points at the resource the field is
// read on. The field is typed as a list of sourceType. Call it from the field's
// implementation and return what it returns:
//
//	func (r *mqlTerraformRootModule) states() ([]any, error) {
//		return plugin.RelatedSources(&r.States, "terraform.state")
//	}
//
// The host answers null where no other asset's records are reachable, an
// empty list where they are and none points at the resource, and the list of
// those resources otherwise, each answered on its own asset. A host that
// predates this answers null. Code in the provider that reads the field gets
// an error: the provider cannot know the answer.
func RelatedSources[T any](field *TValue[T], sourceType string) (T, error) {
	*field = TValue[T]{State: StateIsSet | StateIsNull, Error: &relatedSourcesErr{sourceType: sourceType}}
	var zero T
	return zero, nil
}

// relatedSourcesErr is the value of a field the host answers. It travels as
// the field's error inside the provider, where nothing else can answer it, and
// as DataRes.RelatedSources to the host.
type relatedSourcesErr struct {
	sourceType string
}

func (e *relatedSourcesErr) Error() string {
	return "this field lists the " + e.sourceType + " resources on other assets that point here, and only the host can read them"
}
