// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package lrcore

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"go.mondoo.com/mql/providers-sdk/v1/resources"
	"go.mondoo.com/mql/types"
)

func Schema(ast *LR) (*resources.Schema, error) {
	provider, ok := ast.Options["provider"]
	if !ok {
		return nil, errors.New("missing provider name for resources to generate schema")
	}

	res := &resources.Schema{
		Resources:    make(map[string]*resources.ResourceInfo, len(ast.Resources)),
		Dependencies: make(map[string]*resources.ProviderInfo, 0),
	}

	// `option root` travels in the generated schema, so a compile that only has
	// the schema file - a policy bundle, a lint, an editor - can still tell what
	// hangs off the asset's tree. A connected compile learns the concrete root
	// from the connection instead; this is the declaration. See ADR 031.
	if root, ok := ast.Options["root"]; ok && root != "" {
		res.ProviderRoots = map[string]string{provider: root}
	}

	// Every declared peer is recorded, including core. Core used to be excluded
	// here because it is built into every executor and must never be downloaded
	// as a separate binary -- but that is a fact about *installing* a provider,
	// not about whether the dependency exists, and it belongs at the install
	// decision (see installDependencies) rather than as a name in this loop.
	// Excluding it here also cost core the one thing a declaration carries: a
	// version floor.
	for dep := range ast.imports {
		if !strings.HasSuffix(provider, dep) {
			res.Dependencies[dep] = &resources.ProviderInfo{
				Id:   ast.packProviders[dep],
				Name: dep,
			}
		}
	}

	var schemaErrs []error
	for i := range ast.Resources {
		x, err := resourceSchema(ast.Resources[i], ast)
		if err != nil {
			schemaErrs = append(schemaErrs, err)
			if x == nil {
				continue
			}
		}

		res.Resources[x.Id] = x
	}

	// Aliases share the same *ResourceInfo under a second key. This is how the
	// invariant in resources.proto (Schema.resources) gets established: if a
	// map key in res.Resources differs from its value's `Id`, the entry is an
	// alias from the key to the resource named by `Id`. We deliberately reuse
	// the pointer rather than deep-copy so the two entries stay in lockstep.
	for defName, r := range ast.aliases {
		x, ok := res.Resources[r.ID]
		if !ok {
			var err error
			x, err = resourceSchema(r, ast)
			if err != nil {
				schemaErrs = append(schemaErrs, err)
				if x == nil {
					continue
				}
			}
		}
		res.Resources[defName] = x
	}

	// make sure every resource and field has the provider set
	for _, v := range res.Resources {
		v.Provider = provider
		for _, field := range v.Fields {
			field.Provider = provider
		}
	}

	// Shallowest first, so a parent is finalized before anything that hangs off
	// it, then by name so the order is total.
	//
	// The name tie-break is not cosmetic. Depth alone leaves every same-depth
	// group in Go's randomized map order, and the loop below writes into shared
	// state: an alias and its target are the same *ResourceInfo (see the alias
	// block above), so two aliases of one target both write the same field on
	// the same object, and the first one wins. Whichever spelling that was
	// decided the field's type, so the same .lr produced two different schemas
	// from run to run -- enough to make the ADR 040 change report warn about
	// breaking changes that nobody made.
	sorted := slices.SortedFunc(maps.Keys(res.Resources), func(a, b string) int {
		aDepth := strings.Count(a, ".")
		bDepth := strings.Count(b, ".")
		if aDepth != bDepth {
			return aDepth - bDepth
		}
		return strings.Compare(a, b)
	})

	// In this block we finalize the schema. This means:
	// 1: create implicit resources (eg: sshd.config => create sshd)
	// 2: create implicit fields (eg: sshd.config => sshd { config: {..} })
	for _, name := range sorted {
		v := res.Resources[name]
		if !strings.Contains(name, ".") {
			continue
		}

		rem := name
		fieldInfo := v
		isPrivate := v.Private
		for {
			parent, basename, found := strings.CutLast(rem, ".")
			if !found {
				break
			}

			resource := rem
			rem = parent

			child, ok := res.Resources[rem]
			if !ok {
				child = &resources.ResourceInfo{
					Id:          rem,
					Fields:      map[string]*resources.Field{},
					IsExtension: true,
					// Resource extensions do not set the provider. They are here to
					// indicate that it bridges the resource chain, but it cannot
					// initialize this resource! This is why no provider is set.
				}
				res.Resources[rem] = child
			}

			if _, ok := child.Fields[basename]; !ok {
				child.Fields[basename] = &resources.Field{
					Name:               basename,
					Type:               string(types.Resource(resource)),
					IsMandatory:        false, // it cannot be mandatory if we create it here
					IsImplicitResource: true,
					IsPrivate:          isPrivate,
					Title:              fieldInfo.Title,
					Desc:               fieldInfo.Desc,
					Provider:           provider,
					Maturity:           v.Maturity,
				}
			}

			// Some of the call-chain might have been created by other resources.
			// If this resource, however, is not private, then it must be accessible
			// through the callchain.
			if !isPrivate {
				child.Fields[basename].IsPrivate = false
			}
			fieldInfo = child
		}
	}

	attachAssetToRoots(res, provider)

	// Validate all maturity values
	for name, ri := range res.Resources {
		if err := resources.ValidateMaturity(ri.Maturity); err != nil {
			return nil, fmt.Errorf("resource %s: %w", name, err)
		}
		for fname, f := range ri.Fields {
			if err := resources.ValidateMaturity(f.Maturity); err != nil {
				return nil, fmt.Errorf("resource %s field %s: %w", name, fname, err)
			}
		}
	}

	if err := validateReplacedBy(res, ast); err != nil {
		return nil, err
	}

	if err := validateIdentity(res); err != nil {
		return nil, err
	}

	if len(schemaErrs) > 0 {
		return res, errors.Join(schemaErrs...)
	}
	return res, nil
}

func resourceInit(r *Resource, fields map[string]*resources.Field, ast *LR) (*resources.Init, error) {
	inits := r.GetInitFields()
	if len(inits) == 0 {
		return nil, nil
	}

	args := []*resources.TypedArg{}
	i := inits[0]
	isOptional := false
	for _, arg := range i.Args {
		typ := arg.Type.Type(ast)
		if typ == types.Unset {
			return nil, errors.New("A field in the init that isn't found in the resource must have a type assigned. Field \"" + arg.ID + "\"")
		}

		ref, ok := fields[arg.ID]
		if ok {
			ftype := ref.Type
			if string(typ) != ftype {
				return nil, errors.New("Init field type and resource field type are different: " + r.ID + " field " + arg.ID)
			}
		}

		if arg.Optional {
			isOptional = true
		} else if isOptional {
			return nil, errors.New("A required argument cannot follow an optional argument. Found in init function of " + r.ID)
		}

		args = append(args, &resources.TypedArg{
			Name:     arg.ID,
			Type:     string(typ),
			Optional: arg.Optional,
		})
	}

	return &resources.Init{Args: args}, nil
}

func resourceFields(r *Resource, ast *LR) (map[string]*resources.Field, error) {
	fields := make(map[string]*resources.Field)

	var validationErrs []error
	for _, f := range r.Body.Fields {
		if f.BasicField == nil {
			continue
		}
		refs := []string{}

		if f.BasicField.Args != nil && len(f.BasicField.Args.List) > 0 {
			for _, arg := range f.BasicField.Args.List {
				refs = append(refs, "\""+arg.Type+"\"")
			}
		}

		f.Comments = SanitizeComments(f.Comments)
		f.Comments = lastCommentGroup(f.Comments)
		if verr := validateDocCommentStructure(f.Comments, "field "+r.ID+"."+f.BasicField.ID); verr != nil {
			validationErrs = append(validationErrs, verr)
		}
		title, desc := extractTitleAndDescription(f.Comments)
		var identityRole string
		if f.BasicField.IdentityRole != nil {
			identityRole = *f.BasicField.IdentityRole
			if identityRole == "" {
				validationErrs = append(validationErrs, fmt.Errorf("resource %s field %s: @identity_field needs a role, one of %s",
					r.ID, f.BasicField.ID, strings.Join(resources.IdentityRoles, ", ")))
			}
		}
		fields[f.BasicField.ID] = &resources.Field{
			Name:        f.BasicField.ID,
			Type:        string(f.BasicField.Type.Type(ast)),
			IsMandatory: f.BasicField.isStatic(),
			Title:       title,
			Desc:        desc,
			Refs:        refs,
			IsEmbedded:  f.BasicField.isEmbedded,
			Maturity:    f.BasicField.Maturity,
			ReplacedBy:  f.BasicField.ReplacedBy,
			// Validated against the rest of the schema in validateIdentity.
			IdentityRole: identityRole,
		}
	}

	if len(validationErrs) > 0 {
		return fields, errors.Join(validationErrs...)
	}
	return fields, nil
}

func resourceSchema(r *Resource, ast *LR) (*resources.ResourceInfo, error) {
	// Keep going even if fields had validation errors so we can collect every
	// violation in one pass and the caller can report them all at once.
	fields, fieldsErr := resourceFields(r, ast)

	init, err := resourceInit(r, fields, ast)
	if err != nil {
		return nil, errors.Join(fieldsErr, err)
	}

	if init != nil && r.IsExtension {
		return nil, errors.New("Resource '" + r.ID + "' as an init method AND is flagged as 'extends'. You cannot do both at the same time. Either this resource extends another or it is the root resource that gets extended.")
	}

	res := &resources.ResourceInfo{
		Id:          r.ID,
		Name:        r.ID,
		Title:       r.title,
		Desc:        r.desc,
		Init:        init,
		Private:     r.IsPrivate,
		IsExtension: r.IsExtension,
		Fields:      fields,
		Defaults:    r.Defaults,
		Context:     r.Context,
		Maturity:    r.Maturity,
		Global:      r.IsGlobal,
		Root:        r.IsRoot,
		ReplacedBy:  r.ReplacedBy,
	}

	if r.Identity != nil {
		// Validated against the rest of the schema in validateIdentity.
		res.Identity = &resources.Identity{Kind: *r.Identity}
	}

	if r.ListType != nil {
		res.ListType = string(r.ListType.Type.typeItems(ast))
	}

	return res, fieldsErr
}

// validateReplacedBy checks that every `@replaced_by` names something that
// exists in this schema. The annotation carries the *schema* path of the
// replacement (`os.base.hostname`), not the spelling a user types - the
// relative form is rendered later against whatever root the query compiles
// with - so a typo here would otherwise survive all the way to a message that
// points a user at nothing. See ADR 040.
func validateReplacedBy(res *resources.Schema, ast *LR) error {
	var errs []error

	// A replacement may live in a peer provider: every rooted provider now
	// carries `asset`, which core owns, so `@replaced_by("asset.version")` is
	// the natural way to retire a provider's own scalar version field. Those
	// targets are checked against what the peer's schema actually exposes,
	// recorded while imports were resolved - a cross-provider pointer nobody
	// verifies is exactly the kind that rots.
	peerHasMember := func(resource, field string) bool {
		if ast == nil || ast.importedMembers == nil {
			return false
		}
		members, ok := ast.importedMembers[resource]
		if !ok {
			return false
		}
		_, ok = members[field]
		return ok
	}
	peerHasResource := func(resource string) bool {
		if ast == nil || ast.importedMembers == nil {
			return false
		}
		_, ok := ast.importedMembers[resource]
		return ok
	}

	// The owner of the target - the target itself when it names a resource -
	// has to survive the v15 cutover, or the notice points a user at something
	// that will not compile by the time they read it. Checking it here means
	// checking it once, when the provider is built, instead of discovering it
	// from a confused user.
	reachable := func(what string, name string) {
		if resources.RootReachable(res, name) {
			return
		}
		errs = append(errs, fmt.Errorf("%s: @replaced_by target %q cannot be reached from any asset root, so it stops resolving in v15", what, name))
	}

	check := func(what string, target string) {
		if target == "" {
			return
		}
		if _, ok := res.Resources[target]; ok {
			reachable(what, target)
			return
		}
		if peerHasResource(target) {
			// A peer's resource is reachable by definition of being imported;
			// this provider's roots are not the judge of another's tree.
			return
		}
		// Not a resource, so it has to be a field on one. Only the last segment
		// can be the field name; everything before it is the owning resource,
		// which is itself dotted.
		if owner, field, found := strings.CutLast(target, "."); found && owner != "" {
			if ri, ok := res.Resources[owner]; ok {
				if _, ok := ri.Fields[field]; ok {
					reachable(what, owner)
					return
				}
				errs = append(errs, fmt.Errorf("%s: @replaced_by(%q) - resource %q has no field %q", what, target, owner, field))
				return
			}
			if peerHasResource(owner) {
				if peerHasMember(owner, field) {
					return
				}
				errs = append(errs, fmt.Errorf("%s: @replaced_by(%q) - %q is imported but has no field %q", what, target, owner, field))
				return
			}
		}
		errs = append(errs, fmt.Errorf("%s: @replaced_by(%q) does not name a resource or field in this schema", what, target))
	}

	for name, ri := range res.Resources {
		if ri.ReplacedBy == name {
			errs = append(errs, fmt.Errorf("resource %s: @replaced_by points at itself", name))
		} else {
			check("resource "+name, ri.ReplacedBy)
		}
		for fname, f := range ri.Fields {
			if f.ReplacedBy == name+"."+fname {
				errs = append(errs, fmt.Errorf("resource %s field %s: @replaced_by points at itself", name, fname))
				continue
			}
			check("resource "+name+" field "+fname, f.ReplacedBy)
		}
	}

	slices.SortFunc(errs, func(a, b error) int { return strings.Compare(a.Error(), b.Error()) })
	return errors.Join(errs...)
}

// attachAssetToRoots gives every asset root the `asset` member.
//
// `asset` is what a query asks for the platform, version and identity it is
// looking at. Standing on an asset's root and not being able to ask what asset
// it is has no sensible reading, so this is not a choice a provider makes: it is
// true of every root, and the shape is the same one core defines.
//
// That is why it is attached here rather than written as an alias in each
// provider's schema. A rule that is always true and always identical should not
// be restated once per provider, with a validator to catch whoever forgets -
// and forgetting would be quiet, because `asset` is `@global`: a bare mention
// still resolves, to whichever runtime is executing, which is the wrong asset
// the moment a query has crossed into another one (ADR 031).
//
// The field names core's `asset` directly rather than aliasing it. An alias
// generates a separate resource carrying only the part *this* provider extends
// onto it, which then has to be reconciled with the real one somewhere else;
// naming the resource means there is only ever one of it.
func attachAssetToRoots(res *resources.Schema, provider string) {
	for _, info := range res.Resources {
		if info == nil || !info.GetRoot() {
			continue
		}
		if info.Fields == nil {
			info.Fields = map[string]*resources.Field{}
		}
		if _, ok := info.Fields["asset"]; ok {
			continue
		}
		info.Fields["asset"] = &resources.Field{
			Name:               "asset",
			Type:               string(types.Resource("asset")),
			Provider:           provider,
			IsImplicitResource: true,
			Title:              "Asset this root belongs to",
			Desc:               "Platform, version, identity and labels of the asset this root describes.",
		}
	}
}

// identityMultiRoles are the roles any number of fields of one resource may
// carry. Every other role is single-valued: at most one field, and exactly one
// for `id`.
var identityMultiRoles = []string{
	resources.IdentityRoleCredentials,
	resources.IdentityRoleMemberOf,
	resources.IdentityRoleMembers,
	resources.IdentityRoleOwner,
}

// identityLifecycleRoles state whether an identity can authenticate now. They
// are three spellings of one fact, so a resource carries at most one of them.
var identityLifecycleRoles = []string{
	resources.IdentityRoleEnabled,
	resources.IdentityRoleDisabled,
	resources.IdentityRoleStatus,
}

// identityScalarTypes is what each scalar role accepts. An int in `id`,
// `external_id` or `owner` is read as its decimal string.
var identityScalarTypes = map[string][]types.Type{
	resources.IdentityRoleID:         {types.String, types.Int},
	resources.IdentityRoleName:       {types.String},
	resources.IdentityRoleEmail:      {types.String},
	resources.IdentityRoleExternalID: {types.String, types.Int},
	resources.IdentityRoleEnabled:    {types.Bool},
	resources.IdentityRoleDisabled:   {types.Bool},
	resources.IdentityRoleStatus:     {types.String},
	resources.IdentityRoleCreatedAt:  {types.Time},
	resources.IdentityRoleLastUsed:   {types.Time},
	resources.IdentityRoleExpiresAt:  {types.Time},
}

// secretFieldWords are lower-cased fragments of field names that hold, or
// partly reveal, a secret value. A field so named never carries an identity
// role, so a consumer that reads only role fields never reads a secret.
var secretFieldWords = []string{
	"secret", "password", "privatekey", "keystring",
	"tokenprefix", "tokensuffix", "tokenlasteight", "hint",
}

// secretFieldNames are lower-cased field names that hold a secret value when
// they are the whole name: `github.deployKey.key`, `oci.identity.apiKey.value`.
var secretFieldNames = []string{"key", "value", "token"}

// isSecretShapedField reports whether a field's name says it holds a secret
// value. Only a field that can hold a value is judged: a time, a bool or a
// resource reference holds no secret whatever it is called, so
// `passwordLastUsed time` (when a password was last used) and
// `passwordCredentials []…credential` (the credential resources) stay
// annotatable while `keyString string` does not.
func isSecretShapedField(name string, typ types.Type) bool {
	if !typ.NotSet() && (typ == types.Time || typ == types.Bool || typ.ContainsResource()) {
		return false
	}
	lower := strings.ToLower(name)
	if slices.Contains(secretFieldNames, lower) {
		return true
	}
	for _, w := range secretFieldWords {
		if strings.Contains(lower, w) {
			return true
		}
	}
	return false
}

// identityListElement returns the element resource of a field type that is a
// list of resources: `[]x.user`, or a list-type resource such as
// `microsoft.users`, which counts as a list of its element.
func identityListElement(res *resources.Schema, typ types.Type) (string, bool) {
	if typ.NotSet() {
		return "", false
	}
	if typ.IsArray() {
		child := typ.Child()
		if child.IsResource() {
			return child.ResourceName(), true
		}
		return "", false
	}
	if typ.IsResource() {
		if ri := res.Resources[typ.ResourceName()]; ri != nil && ri.ListType != "" {
			if lt := types.Type(ri.ListType); lt.IsResource() {
				return lt.ResourceName(), true
			}
		}
	}
	return "", false
}

// validateIdentity checks every `@identity` and `@identity_field` annotation
// against the closed kind and role lists and against the schema: each role on
// a field of the type it needs, every resource a role points at annotated with
// the kind the role needs, one `id` per identity, and no role on a field that
// a collection cannot read or that holds a secret. Every violation is its own
// error, sorted and joined, so one run reports all of them.
//
// What is checked is shape, not meaning: a wrong field annotated as `id` with
// the right type passes. That part is review against the provider's API.
func validateIdentity(res *resources.Schema) error {
	var errs []error
	fail := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf(format, args...))
	}

	// An alias shares its target's *ResourceInfo, so each one is checked once,
	// under its canonical id.
	seen := map[*resources.ResourceInfo]struct{}{}
	for _, key := range slices.Sorted(maps.Keys(res.Resources)) {
		ri := res.Resources[key]
		if ri == nil {
			continue
		}
		if _, ok := seen[ri]; ok {
			continue
		}
		seen[ri] = struct{}{}
		name := ri.Id
		if name == "" {
			name = key
		}
		validateIdentityResource(res, name, ri, fail)
	}

	slices.SortFunc(errs, func(a, b error) int { return strings.Compare(a.Error(), b.Error()) })
	return errors.Join(errs...)
}

func validateIdentityResource(res *resources.Schema, name string, ri *resources.ResourceInfo, fail func(string, ...any)) {
	annotated := ri.Identity != nil
	kind := ri.GetIdentity().GetKind()
	if annotated {
		if !slices.Contains(resources.IdentityKinds, kind) {
			fail("resource %s: @identity(%q) is not an identity kind, use one of %s",
				name, kind, strings.Join(resources.IdentityKinds, ", "))
		}
		if ri.IsExtension {
			fail("resource %s: @identity cannot be set on an extend resource, set it where the resource is defined", name)
		}
	}

	byRole := map[string][]string{}
	for _, fname := range slices.Sorted(maps.Keys(ri.Fields)) {
		f := ri.Fields[fname]
		if f == nil || f.IdentityRole == "" {
			continue
		}
		where := "resource " + name + " field " + fname
		raw := f.IdentityRole
		if !annotated {
			fail("%s: @identity_field(%q) is set on a resource without @identity", where, raw)
			continue
		}

		role, value := resources.SplitIdentityRole(raw)
		if !slices.Contains(resources.IdentityRoles, role) {
			fail("%s: @identity_field(%q) is not an identity role, use one of %s",
				where, raw, strings.Join(resources.IdentityRoles, ", "))
			continue
		}
		if role == resources.IdentityRoleStatus {
			if value == "" {
				fail("%s: @identity_field(%q) needs the active value, written status=<active value>", where, raw)
			}
		} else if strings.Contains(raw, "=") {
			fail("%s: @identity_field(%q) - only the status role takes a value after '='", where, raw)
		}

		if len(f.Refs) > 0 {
			fail("%s: @identity_field(%q) cannot be set on a field with arguments, a collection cannot pass them", where, raw)
		}
		if f.Maturity == resources.MaturityDeprecated {
			fail("%s: @identity_field(%q) cannot be set on a deprecated field, set it on the replacement", where, raw)
		}
		typ := types.Type(f.Type)
		if isSecretShapedField(fname, typ) {
			fail("%s: @identity_field(%q) cannot be set on a field whose name says it holds a secret", where, raw)
		}

		validateIdentityRoleType(res, where, raw, role, typ, fail)
		byRole[role] = append(byRole[role], fname)
	}

	if !annotated {
		return
	}

	switch ids := byRole[resources.IdentityRoleID]; len(ids) {
	case 0:
		fail("resource %s: @identity(%q) needs exactly one field with @identity_field(%q), found none",
			name, kind, resources.IdentityRoleID)
	case 1:
	default:
		fail("resource %s: @identity(%q) needs exactly one field with @identity_field(%q), found %d: %s",
			name, kind, resources.IdentityRoleID, len(ids), strings.Join(ids, ", "))
	}
	for _, role := range resources.IdentityRoles {
		if role == resources.IdentityRoleID || slices.Contains(identityMultiRoles, role) {
			continue
		}
		if fields := byRole[role]; len(fields) > 1 {
			fail("resource %s: @identity_field(%q) is set on more than one field: %s",
				name, role, strings.Join(fields, ", "))
		}
	}

	var lifecycle []string
	for _, role := range identityLifecycleRoles {
		lifecycle = append(lifecycle, byRole[role]...)
	}
	if len(lifecycle) > 1 {
		slices.Sort(lifecycle)
		fail("resource %s: at most one field may carry enabled, disabled or status, found: %s",
			name, strings.Join(lifecycle, ", "))
	}

	onlyOn := func(role string, allowed bool, what string) {
		if fields := byRole[role]; len(fields) > 0 && !allowed {
			fail("resource %s: @identity_field(%q) is only allowed on %s, not on @identity(%q) (field %s)",
				name, role, what, kind, strings.Join(fields, ", "))
		}
	}
	isCredential := kind == resources.IdentityKindCredential
	onlyOn(resources.IdentityRoleCredentials, !isCredential, "identities other than credentials")
	onlyOn(resources.IdentityRoleMemberOf, !isCredential, "identities other than credentials")
	onlyOn(resources.IdentityRoleExpiresAt, isCredential, `@identity("credential")`)
	onlyOn(resources.IdentityRoleMembers, kind == resources.IdentityKindGroup, `@identity("group")`)
}

// validateIdentityRoleType checks that a field's type is what its role needs,
// and that every resource the role points at has the identity kind it needs.
func validateIdentityRoleType(res *resources.Schema, where string, raw string, role string, typ types.Type, fail func(string, ...any)) {
	if allowed, ok := identityScalarTypes[role]; ok {
		if !slices.Contains(allowed, typ) {
			labels := make([]string, len(allowed))
			for i, t := range allowed {
				labels[i] = t.Label()
			}
			fail("%s: @identity_field(%q) needs a field of type %s, found %s",
				where, raw, strings.Join(labels, " or "), typeLabel(string(typ)))
		}
		return
	}

	targetKind := func(resource string) (string, bool) {
		ri := res.Resources[resource]
		if ri == nil || ri.Identity == nil {
			return "", false
		}
		return ri.Identity.Kind, true
	}

	switch role {
	case resources.IdentityRoleCredentials, resources.IdentityRoleMemberOf, resources.IdentityRoleMembers:
		elem, ok := identityListElement(res, typ)
		if !ok {
			fail("%s: @identity_field(%q) needs a field of type list of identity resources, found %s",
				where, raw, typeLabel(string(typ)))
			return
		}
		got, ok := targetKind(elem)
		if !ok {
			fail("%s: @identity_field(%q) points at %s, which has no @identity", where, raw, elem)
			return
		}
		want := ""
		switch role {
		case resources.IdentityRoleCredentials:
			want = resources.IdentityKindCredential
		case resources.IdentityRoleMemberOf:
			want = resources.IdentityKindGroup
		}
		if want != "" && got != want {
			fail("%s: @identity_field(%q) needs resources with @identity(%q), %s has @identity(%q)",
				where, raw, want, elem, got)
		}

	case resources.IdentityRoleOwner:
		elemType := typ
		if elem, ok := identityListElement(res, typ); ok {
			elemType = types.Resource(elem)
		} else if !typ.NotSet() && typ.IsArray() {
			elemType = typ.Child()
		}
		switch {
		case elemType == types.String || elemType == types.Int:
		case elemType.IsResource():
			elem := elemType.ResourceName()
			got, ok := targetKind(elem)
			if !ok {
				fail("%s: @identity_field(%q) points at %s, which has no @identity", where, raw, elem)
			} else if got == resources.IdentityKindCredential {
				fail("%s: @identity_field(%q) points at %s, a credential; an owner is the identity a credential belongs to",
					where, raw, elem)
			}
		default:
			fail("%s: @identity_field(%q) needs a field of type string, int, an identity resource or a list of them, found %s",
				where, raw, typeLabel(string(typ)))
		}
	}
}
