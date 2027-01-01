// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"sync"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/heroku/connection"
)

func (r *mqlHeroku) id() (string, error) {
	return "heroku", nil
}

func herokuConn(runtime *plugin.Runtime) *connection.HerokuConnection {
	return runtime.Connection.(*connection.HerokuConnection)
}

// herokuRoot returns the cached root resource, whose lists every typed
// reference resolves through.
func herokuRoot(runtime *plugin.Runtime) (*mqlHeroku, error) {
	obj, err := CreateResource(runtime, "heroku", nil)
	if err != nil {
		return nil, err
	}
	return obj.(*mqlHeroku), nil
}

// timeData returns a time, or null for the zero time the API never sent.
func timeData(t time.Time) *llx.RawData {
	if t.IsZero() {
		return llx.NilData
	}
	return llx.TimeData(t)
}

// stringData returns a string, or null when it is empty.
func stringData(s string) *llx.RawData {
	if s == "" {
		return llx.NilData
	}
	return llx.StringData(s)
}

func strSliceToAny(in []string) []any {
	out := make([]any, len(in))
	for i := range in {
		out[i] = in[i]
	}
	return out
}

// stringArg returns the string value of an init argument.
func stringArg(args map[string]*llx.RawData, key string) string {
	if v, ok := args[key]; ok && v != nil {
		if s, ok := v.Value.(string); ok {
			return s
		}
	}
	return ""
}

// identityArgs reads the `id` and `name` init arguments. Heroku accepts
// either as the identity of a team, app, space, pipeline or stack.
func identityArgs(resource string, args map[string]*llx.RawData) (id, name, identity string, err error) {
	id = stringArg(args, "id")
	name = stringArg(args, "name")
	identity = id
	if identity == "" {
		identity = name
	}
	if identity == "" {
		return "", "", "", errors.New(resource + " requires an id or a name")
	}
	return id, name, identity, nil
}

type mqlHerokuInternal struct {
	indexLock sync.Mutex
	indexes   map[string]*identityIndex

	addonLock    sync.Mutex
	addonsLoaded bool
	addonsByApp  map[string][]any
	// addonsPerApp marks apps an attachment ties to an add-on the account-wide
	// list does not carry; their add-ons are read per app.
	addonsPerApp map[string]bool

	couplingLock    sync.Mutex
	couplingsLoaded bool
	couplingsByPipe map[string][]any
	couplingsByApp  map[string]*mqlHerokuPipelineCoupling
}

// identityIndex finds a resource of a cached list by id or by name.
type identityIndex struct {
	byID   map[string]any
	byName map[string]any
}

func newIdentityIndex(list []any, idName func(any) (string, string)) *identityIndex {
	x := &identityIndex{byID: make(map[string]any, len(list)), byName: make(map[string]any, len(list))}
	for _, item := range list {
		id, name := idName(item)
		// The first resource with an id or name wins, as a list scan would.
		if _, ok := x.byID[id]; id != "" && !ok {
			x.byID[id] = item
		}
		if _, ok := x.byName[name]; name != "" && !ok {
			x.byName[name] = item
		}
	}
	return x
}

// find returns the resource with the given id, or, when no id is given, the
// one with the given name.
func (x *identityIndex) find(id, name string) any {
	if id != "" {
		return x.byID[id]
	}
	if name != "" {
		return x.byName[name]
	}
	return nil
}

// findInList looks a resource up in one of the root's cached lists. The index
// over the list is built once, the first time the list is searched.
func (r *mqlHeroku) findInList(kind string, list []any, id, name string, idName func(any) (string, string)) any {
	r.indexLock.Lock()
	x, ok := r.indexes[kind]
	if !ok {
		x = newIdentityIndex(list, idName)
		if r.indexes == nil {
			r.indexes = map[string]*identityIndex{}
		}
		r.indexes[kind] = x
	}
	r.indexLock.Unlock()
	return x.find(id, name)
}

// cachedResource returns a resource the runtime already holds under the
// given id.
func cachedResource(runtime *plugin.Runtime, resource, id string) (plugin.Resource, bool) {
	if id == "" {
		return nil, false
	}
	return runtime.Resources.Get(resource + "\x00" + id)
}

// fetchMissing asks the API for a record that the cached lists do not carry.
// A record the API does not know (404) yields nil; that answer, and a
// refusal, are remembered on the connection so the same lookup is not sent
// again. Transient failures are not remembered.
func fetchMissing[T any](runtime *plugin.Runtime, resource, identity string, fetch func() (*T, error)) (*T, error) {
	conn := herokuConn(runtime)
	key := resource + "\x00" + identity
	if err, ok := conn.Miss(key); ok {
		return nil, err
	}
	rec, err := fetch()
	if err != nil {
		if connection.IsNotFound(err) {
			conn.RememberMiss(key, nil)
			return nil, nil
		}
		err = connection.Classify(err, connection.ScopeRead)
		conn.RememberMiss(key, err)
		return nil, err
	}
	return rec, nil
}

func (r *mqlHeroku) teams() ([]any, error) {
	teams, err := herokuConn(r.MqlRuntime).Client().TeamList(context.Background(), connection.ListRange())
	if err != nil {
		return nil, connection.Classify(err, connection.ScopeRead)
	}
	res := make([]any, 0, len(teams))
	for i := range teams {
		team, err := newHerokuTeam(r.MqlRuntime, &teams[i])
		if err != nil {
			return nil, err
		}
		res = append(res, team)
	}
	return res, nil
}

func (r *mqlHeroku) enterpriseAccounts() ([]any, error) {
	accounts, err := herokuConn(r.MqlRuntime).Client().EnterpriseAccountList(context.Background(), connection.ListRange())
	if err != nil {
		return nil, connection.Classify(err, connection.ScopeRead)
	}
	res := make([]any, 0, len(accounts))
	for i := range accounts {
		ea, err := newHerokuEnterpriseAccount(r.MqlRuntime, &accounts[i])
		if err != nil {
			return nil, err
		}
		res = append(res, ea)
	}
	return res, nil
}

func (r *mqlHeroku) apps() ([]any, error) {
	apps, err := herokuConn(r.MqlRuntime).Client().AppList(context.Background(), connection.ListRange())
	if err != nil {
		return nil, connection.Classify(err, connection.ScopeRead)
	}
	res := make([]any, 0, len(apps))
	for i := range apps {
		app, err := newHerokuApp(r.MqlRuntime, &apps[i])
		if err != nil {
			return nil, err
		}
		res = append(res, app)
	}
	return res, nil
}

func (r *mqlHeroku) spaces() ([]any, error) {
	spaces, err := herokuConn(r.MqlRuntime).Client().SpaceList(context.Background(), connection.ListRange())
	if err != nil {
		return nil, connection.Classify(err, connection.ScopeRead)
	}
	res := make([]any, 0, len(spaces))
	for i := range spaces {
		space, err := newHerokuSpace(r.MqlRuntime, &spaces[i])
		if err != nil {
			return nil, err
		}
		res = append(res, space)
	}
	return res, nil
}

func (r *mqlHeroku) pipelines() ([]any, error) {
	pipelines, err := herokuConn(r.MqlRuntime).Client().PipelineList(context.Background(), connection.ListRange())
	if err != nil {
		return nil, connection.Classify(err, connection.ScopeRead)
	}
	res := make([]any, 0, len(pipelines))
	for i := range pipelines {
		p, err := newHerokuPipeline(r.MqlRuntime, &pipelines[i])
		if err != nil {
			return nil, err
		}
		res = append(res, p)
	}
	return res, nil
}

func (r *mqlHeroku) stacks() ([]any, error) {
	stacks, err := herokuConn(r.MqlRuntime).Client().StackList(context.Background(), connection.ListRange())
	if err != nil {
		return nil, connection.Classify(err, connection.ScopeRead)
	}
	res := make([]any, 0, len(stacks))
	for i := range stacks {
		s := &stacks[i]
		stack, err := CreateResource(r.MqlRuntime, "heroku.stack", map[string]*llx.RawData{
			"__id":      llx.StringData(s.ID),
			"id":        llx.StringData(s.ID),
			"name":      llx.StringData(s.Name),
			"state":     llx.StringData(s.State),
			"isDefault": llx.BoolData(s.Default),
			"createdAt": timeData(s.CreatedAt),
			"updatedAt": timeData(s.UpdatedAt),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, stack)
	}
	return res, nil
}

func initHerokuStack(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	id, name, identity, err := identityArgs("heroku.stack", args)
	if err != nil {
		return nil, nil, err
	}
	root, err := herokuRoot(runtime)
	if err != nil {
		return nil, nil, err
	}
	stacks := root.GetStacks()
	if stacks.Error != nil {
		return nil, nil, stacks.Error
	}
	found := root.findInList("heroku.stack", stacks.Data, id, name, stackIDName)
	if found == nil {
		return nil, nil, errors.New("heroku.stack " + identity + " not found")
	}
	return nil, found.(*mqlHerokuStack), nil
}

func stackIDName(x any) (string, string) {
	s := x.(*mqlHerokuStack)
	return s.Id.Data, s.Name.Data
}

// stackRef resolves a stack reference through the cached stack list. A stack
// the list no longer carries is built from the reference itself. When the list
// could not be read, the fields only the list has return its error.
func stackRef(runtime *plugin.Runtime, id, name string) (*mqlHerokuStack, error) {
	if id == "" && name == "" {
		return nil, nil
	}
	root, err := herokuRoot(runtime)
	if err != nil {
		return nil, err
	}
	stacks := root.GetStacks()
	unknown := llx.NilData
	if stacks.Error != nil {
		unknown = &llx.RawData{Error: stacks.Error}
	} else {
		if found := root.findInList("heroku.stack", stacks.Data, id, name, stackIDName); found != nil {
			return found.(*mqlHerokuStack), nil
		}
	}
	// A reference that carries only a name is keyed by it, so two such stacks
	// do not share the empty id in the cache.
	cacheID := id
	if cacheID == "" {
		cacheID = "name/" + name
	}
	obj, err := CreateResource(runtime, "heroku.stack", map[string]*llx.RawData{
		"__id":      llx.StringData(cacheID),
		"id":        stringData(id),
		"name":      stringData(name),
		"state":     unknown,
		"isDefault": unknown,
		"createdAt": unknown,
		"updatedAt": unknown,
	})
	if err != nil {
		return nil, err
	}
	return obj.(*mqlHerokuStack), nil
}

func (r *mqlHeroku) oauthAuthorizations() ([]any, error) {
	auths, err := herokuConn(r.MqlRuntime).Client().OAuthAuthorizationList(context.Background(), connection.ListRange())
	if err != nil {
		return nil, connection.Classify(err, connection.ScopeGlobal)
	}
	res := make([]any, 0, len(auths))
	for i := range auths {
		a, err := newHerokuOAuthAuthorization(r.MqlRuntime, &auths[i])
		if err != nil {
			return nil, err
		}
		res = append(res, a)
	}
	return res, nil
}

func (r *mqlHeroku) oauthClients() ([]any, error) {
	clients, err := herokuConn(r.MqlRuntime).Client().OAuthClientList(context.Background(), connection.ListRange())
	if err != nil {
		return nil, connection.Classify(err, connection.ScopeGlobal)
	}
	res := make([]any, 0, len(clients))
	for i := range clients {
		c := &clients[i]
		redirectScheme, redirectHost := urlParts(c.RedirectURI)
		client, err := CreateResource(r.MqlRuntime, "heroku.oauthClient", map[string]*llx.RawData{
			"__id":              llx.StringData(c.ID),
			"id":                llx.StringData(c.ID),
			"name":              llx.StringData(c.Name),
			"redirectUrlScheme": stringData(redirectScheme),
			"redirectUrlHost":   stringData(redirectHost),
			"ignoresDelinquent": llx.BoolDataPtr(c.IgnoresDelinquent),
			"createdAt":         timeData(c.CreatedAt),
			"updatedAt":         timeData(c.UpdatedAt),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, client)
	}
	return res, nil
}
