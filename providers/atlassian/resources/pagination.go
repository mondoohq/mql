// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/ctreminiom/go-atlassian/v2/pkg/infra/models"
	"github.com/rs/zerolog/log"
)

const (
	// maxListPages bounds every offset-paginated walk, for a server that keeps
	// announcing more pages. It is far above what a real site needs.
	maxListPages = 10000
	// maxEmptyListPages is how many empty pages in a row a walk follows before
	// it takes them for the end of the list.
	maxEmptyListPages = 10
)

// listPage is one page of an offset-paginated list.
type listPage[T any] struct {
	items []*T
	// more says whether to request another page, and next is its offset.
	more bool
	next int
}

// walkListPages requests page after page and hands every item to visit. Jira
// and Confluence may cap a page below the size that was asked for, so a short
// page is not the end of the list: fetch has to derive "more" from what the
// API says about the list.
//
// A server that sends the same page for two offsets ends the walk with an
// error, because the rest of the list can't be read and a partial list would
// look complete.
func walkListPages[T any](list string, id func(*T) string, fetch func(offset int) (listPage[T], error), visit func(*T) error) error {
	seen := map[string]struct{}{}
	offset := 0
	empty := 0
	for range maxListPages {
		page, err := fetch(offset)
		if err != nil {
			return err
		}

		if key := pageKey(page.items, id); key != "" {
			if _, ok := seen[key]; ok {
				return fmt.Errorf("%s returned the same page twice, stopping pagination at offset %d", list, offset)
			}
			seen[key] = struct{}{}
		}
		for _, item := range page.items {
			if item == nil {
				continue
			}
			if err := visit(item); err != nil {
				return err
			}
		}

		if !page.more || page.next <= offset {
			return nil
		}
		if len(page.items) > 0 {
			empty = 0
		} else if empty++; empty >= maxEmptyListPages {
			log.Warn().Str("list", list).Int("offset", offset).Msg("atlassian> only empty pages left, stopping pagination")
			return nil
		}
		offset = page.next
	}
	return fmt.Errorf("%s has more than %d pages, stopping pagination", list, maxListPages)
}

// pageKey identifies a page by the ids of its items. It is empty if the page
// has no item with an id.
func pageKey[T any](items []*T, id func(*T) string) string {
	var ids []string
	for _, item := range items {
		if item == nil {
			continue
		}
		if v := id(item); v != "" {
			ids = append(ids, v)
		}
	}
	return strings.Join(ids, "\x00")
}

// jiraListPage reads the end of a Jira list from isLast and total. Either can
// be missing from a response; without both, the list ends with an empty page.
func jiraListPage[T any](items []*T, offset int, isLast bool, total int) listPage[T] {
	next := offset + len(items)
	return listPage[T]{
		items: items,
		next:  next,
		more:  len(items) > 0 && !isLast && (total <= 0 || next < total),
	}
}

// confluenceListPage reads the end of a Confluence list from the response.
// Confluence links the next page in _links.next as long as there is one. The
// link's start is used rather than the number of items received, because
// Confluence leaves out items the user may not see after it has cut the page,
// so a page can be short or even empty in the middle of a list. The body is
// decoded here because the SDK drops the link for some of the lists.
//
// Without a link, a page that is full by the server's own limit is followed by
// another request, and any other page is the last one.
func confluenceListPage[T any](items []*T, offset int, requested int, resp *models.ResponseScheme) listPage[T] {
	var body struct {
		Limit int `json:"limit"`
		Links struct {
			Next string `json:"next"`
		} `json:"_links"`
	}
	if resp != nil {
		// The SDK has already decoded this body. Fields that can't be read stay
		// empty, which is the case without a link.
		_ = json.Unmarshal(resp.Bytes.Bytes(), &body)
	}

	page := listPage[T]{items: items, next: offset + len(items)}
	if body.Links.Next != "" {
		page.more = true
		if u, err := url.Parse(body.Links.Next); err == nil {
			if start, err := strconv.Atoi(u.Query().Get("start")); err == nil && start > offset {
				page.next = start
			}
		}
		return page
	}

	limit := requested
	if body.Limit > 0 && body.Limit < requested {
		limit = body.Limit
	}
	page.more = len(items) > 0 && len(items) >= limit
	return page
}
