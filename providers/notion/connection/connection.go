// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/jomei/notionapi"

	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// Flag Options
const (
	OPTION_TOKEN = "token"
)

// NOTION_TOKEN_VAR is the environment variable that carries the internal
// integration token when --token is not passed on the CLI.
const NOTION_TOKEN_VAR = "NOTION_TOKEN"

// notionAPIVersion pins the Notion-Version header. The community SDK sends
// it on every request once configured here, and Request sends it on the raw
// calls; bump it deliberately, since a version bump can change response
// shapes.
//
// 2025-09-03 is the first version under which search returns the data
// sources of multi-source databases. Under 2022-06-28 a database that holds
// more than one data source disappears from search, so a scan misses it.
const notionAPIVersion = "2025-09-03"

// notionAPIBaseURL is the root of Notion's REST API, used by Request.
const notionAPIBaseURL = "https://api.notion.com/v1"

// notionMaxRetries bounds how often Request retries a 429, matching the
// community SDK's default.
const notionMaxRetries = 3

// Platforms is the static catalog of platforms this provider emits. The build
// exports it into dist/notion.json so the CLI and generated docs can
// list what the provider supports. Add an entry here for every platform your
// asset discovery produces.
var Platforms = []*plugin.PlatformInfo{
	{Name: "notion", Title: "Notion", Family: []string{"notion"}, Kind: []string{"api"}, Runtime: []string{"notion"}},
}

type NotionConnection struct {
	plugin.Connection
	Conf    *inventory.Config
	asset   *inventory.Asset
	client  *notionapi.Client
	botUser *notionapi.User // captured during Verify(), backs notion.bot

	// token, httpClient and baseURL back Request, for the endpoints whose
	// 2025-09-03 shapes the community SDK cannot decode.
	token      string
	httpClient *http.Client
	baseURL    string
}

func NewNotionConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*NotionConnection, error) {
	conn := &NotionConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
	}

	token := os.Getenv(NOTION_TOKEN_VAR)
	if t, ok := conf.Options[OPTION_TOKEN]; ok && t != "" {
		token = t
	}
	for _, cred := range conf.Credentials {
		if cred.Type == vault.CredentialType_password {
			token = string(cred.Secret)
		}
	}
	if token == "" {
		return nil, errors.New("a valid Notion internal integration token is required " +
			"(set NOTION_TOKEN or use --token)")
	}

	conn.client = notionapi.NewClient(notionapi.Token(token),
		notionapi.WithVersion(notionAPIVersion))
	conn.token = token
	conn.httpClient = http.DefaultClient
	conn.baseURL = notionAPIBaseURL

	return conn, nil
}

func (c *NotionConnection) Name() string {
	return "notion"
}

func (c *NotionConnection) Asset() *inventory.Asset {
	return c.asset
}

// Client returns the authenticated Notion API client.
func (c *NotionConnection) Client() *notionapi.Client {
	return c.client
}

// BotUser returns the integration's own bot identity, captured during
// Verify() so notion.bot never needs a second round trip.
func (c *NotionConnection) BotUser() *notionapi.User {
	return c.botUser
}

// isUnauthorized reports whether err is Notion's 401. It unwraps rather than
// asserting on the concrete type directly, so a wrapped error still resolves
// to the actionable "check your token" message instead of falling through to
// the generic one. This mirrors isRestrictedResource in the resources package.
func isUnauthorized(err error) bool {
	var apiErr *notionapi.Error
	if !errors.As(err, &apiErr) {
		return false
	}
	return apiErr.Status == http.StatusUnauthorized
}

// Verify calls users/me, the cheapest authenticated endpoint Notion offers,
// to confirm the token is valid and to capture the integration's own bot
// identity up front.
func (c *NotionConnection) Verify() error {
	me, err := c.client.User.Me(context.Background())
	if err != nil {
		if isUnauthorized(err) {
			return errors.New("invalid Notion integration token, verify the token and try again")
		}
		return errors.Wrap(err, "failed to verify Notion credentials")
	}
	c.botUser = me
	return nil
}

// Request sends one call to Notion's REST API with the connection's token
// and pinned Notion-Version, and decodes a 200 answer into out. path is
// relative to /v1, for example "search". A non-200 answer is returned as a
// *notionapi.Error, the same type the community SDK returns, so callers
// classify both alike. A 429 is retried after its Retry-After delay, up to
// notionMaxRetries times.
func (c *NotionConnection) Request(ctx context.Context, method, path string, body, out any) error {
	var payload []byte
	if body != nil {
		var err error
		payload, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}
	url := strings.TrimSuffix(c.baseURL, "/") + "/" + strings.TrimPrefix(path, "/")

	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(payload))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+c.token)
		req.Header.Set("Notion-Version", notionAPIVersion)
		req.Header.Set("Content-Type", "application/json")

		res, err := c.httpClient.Do(req)
		if err != nil {
			return err
		}
		data, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil {
			return err
		}

		if res.StatusCode == http.StatusTooManyRequests && attempt < notionMaxRetries {
			wait, err := strconv.Atoi(res.Header.Get("Retry-After"))
			if err != nil || wait < 0 {
				wait = 1
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(wait) * time.Second):
			}
			continue
		}
		if res.StatusCode != http.StatusOK {
			return decodeNotionError(res.StatusCode, data)
		}
		if out == nil {
			return nil
		}
		return json.Unmarshal(data, out)
	}
}

// decodeNotionError turns a non-200 answer into a *notionapi.Error. Notion
// answers errors with {"object":"error","status":...,"code":...,"message":...};
// a body that is not that shape (a proxy's HTML page) still yields an error
// that carries the HTTP status.
func decodeNotionError(status int, data []byte) error {
	apiErr := &notionapi.Error{}
	if err := json.Unmarshal(data, apiErr); err != nil || apiErr.Object != notionapi.ObjectTypeError {
		apiErr = &notionapi.Error{Status: status, Message: fmt.Sprintf("notion answered HTTP %d", status)}
	}
	if apiErr.Status == 0 {
		apiErr.Status = status
	}
	return apiErr
}
