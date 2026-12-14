// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"go.mondoo.com/mql/llx"
)

// codexTokenUsage mirrors Codex's TokenUsage record. input_tokens includes
// cached_input_tokens; output_tokens includes reasoning_output_tokens.
type codexTokenUsage struct {
	InputTokens           int64 `json:"input_tokens"`
	CachedInputTokens     int64 `json:"cached_input_tokens"`
	CacheWriteInputTokens int64 `json:"cache_write_input_tokens"`
	OutputTokens          int64 `json:"output_tokens"`
	ReasoningOutputTokens int64 `json:"reasoning_output_tokens"`
}

func (u *codexTokenUsage) add(o codexTokenUsage) {
	u.InputTokens += o.InputTokens
	u.CachedInputTokens += o.CachedInputTokens
	u.CacheWriteInputTokens += o.CacheWriteInputTokens
	u.OutputTokens += o.OutputTokens
	u.ReasoningOutputTokens += o.ReasoningOutputTokens
}

func (u codexTokenUsage) sub(o codexTokenUsage) codexTokenUsage {
	return codexTokenUsage{
		InputTokens:           u.InputTokens - o.InputTokens,
		CachedInputTokens:     u.CachedInputTokens - o.CachedInputTokens,
		CacheWriteInputTokens: u.CacheWriteInputTokens - o.CacheWriteInputTokens,
		OutputTokens:          u.OutputTokens - o.OutputTokens,
		ReasoningOutputTokens: u.ReasoningOutputTokens - o.ReasoningOutputTokens,
	}
}

func (r *mqlOpenaiCodex) models() ([]any, error) {
	afs := r.afs()
	totals := map[string]codexTokenUsage{}
	_ = afs.Walk(filepath.Join(r.codexDir(), "sessions"), func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() {
			return nil
		}
		name := info.Name()
		if !strings.HasPrefix(name, "rollout-") || !strings.HasSuffix(name, ".jsonl") {
			return nil
		}
		f, err := afs.Open(path)
		if err != nil {
			return nil
		}
		defer f.Close()
		codexSessionModelUsage(f, totals)
		return nil
	})

	names := make([]string, 0, len(totals))
	for name := range totals {
		names = append(names, name)
	}
	sort.Strings(names)

	result := make([]any, 0, len(names))
	for _, name := range names {
		u := totals[name]
		res, err := CreateResource(r.MqlRuntime, "openai.codex.modelUsage", map[string]*llx.RawData{
			"__id":                     llx.StringData("openai.codex.modelUsage/" + r.codexDir() + "/" + name),
			"name":                     llx.StringData(name),
			"inputTokens":              llx.IntData(max(u.InputTokens-u.CachedInputTokens, 0)),
			"outputTokens":             llx.IntData(u.OutputTokens),
			"reasoningOutputTokens":    llx.IntData(u.ReasoningOutputTokens),
			"cacheReadInputTokens":     llx.IntData(u.CachedInputTokens),
			"cacheCreationInputTokens": llx.IntData(u.CacheWriteInputTokens),
		})
		if err != nil {
			return nil, err
		}
		result = append(result, res)
	}
	return result, nil
}

// codexSessionModelUsage adds one rollout file's token usage to totals, keyed
// by model. A rollout records a turn_context (carrying the model) at the start
// of each turn, and token_count events carrying the session's running total.
// Each running-total increase is credited to the model of the current turn,
// so a session that switches model splits correctly and a repeated
// token_count adds nothing. Only lines naming one of those two records are
// decoded; the rest of the file is the conversation and is skipped.
func codexSessionModelUsage(rd io.Reader, totals map[string]codexTokenUsage) {
	var (
		model string
		prev  codexTokenUsage
	)
	br := bufio.NewReader(rd)
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			switch {
			case bytes.Contains(line, []byte(`"turn_context"`)):
				var rec struct {
					Type    string `json:"type"`
					Payload struct {
						Model string `json:"model"`
					} `json:"payload"`
				}
				if json.Unmarshal(line, &rec) == nil && rec.Type == "turn_context" && rec.Payload.Model != "" {
					model = rec.Payload.Model
				}
			case bytes.Contains(line, []byte(`"token_count"`)):
				var rec struct {
					Type    string `json:"type"`
					Payload struct {
						Type string `json:"type"`
						Info *struct {
							Total codexTokenUsage `json:"total_token_usage"`
						} `json:"info"`
					} `json:"payload"`
				}
				if json.Unmarshal(line, &rec) != nil || rec.Type != "event_msg" ||
					rec.Payload.Type != "token_count" || rec.Payload.Info == nil {
					break
				}
				total := rec.Payload.Info.Total
				delta := total.sub(prev)
				prev = total
				if model == "" || delta.InputTokens < 0 || delta.OutputTokens < 0 {
					// No turn seen yet, or the running total went down (a
					// compaction can reset it): nothing to credit.
					break
				}
				agg := totals[model]
				agg.add(delta)
				totals[model] = agg
			}
		}
		if err != nil {
			return
		}
	}
}
