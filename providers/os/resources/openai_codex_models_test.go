// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCodexSessionModelUsage(t *testing.T) {
	// A session that runs two turns on gpt-5.3-codex, then switches to
	// gpt-5.5. Token counts are the session's running total; the first
	// token_count has no info yet and one is repeated.
	rollout := strings.Join([]string{
		`{"timestamp":"2026-11-30T10:00:00.000Z","type":"session_meta","payload":{"id":"0199","timestamp":"2026-11-30T10:00:00.000Z","cwd":"/home/dev/src/app","originator":"codex_cli_rs","cli_version":"0.63.0"}}`,
		`{"timestamp":"2026-11-30T10:00:01.000Z","type":"event_msg","payload":{"type":"token_count","info":null,"rate_limits":null}}`,
		`{"timestamp":"2026-11-30T10:00:01.000Z","type":"turn_context","payload":{"cwd":"/home/dev/src/app","approval_policy":"on-request","model":"gpt-5.3-codex","summary":"auto"}}`,
		`{"timestamp":"2026-11-30T10:00:02.000Z","type":"response_item","payload":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"mentions \"token_count\" in prose"}]}}`,
		`{"timestamp":"2026-11-30T10:00:05.000Z","type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":1000,"cached_input_tokens":600,"output_tokens":200,"reasoning_output_tokens":50,"total_tokens":1200},"last_token_usage":{"input_tokens":1000,"cached_input_tokens":600,"output_tokens":200,"reasoning_output_tokens":50,"total_tokens":1200},"model_context_window":272000},"rate_limits":null}}`,
		`{"timestamp":"2026-11-30T10:00:05.000Z","type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":1000,"cached_input_tokens":600,"output_tokens":200,"reasoning_output_tokens":50,"total_tokens":1200},"last_token_usage":{"input_tokens":1000,"cached_input_tokens":600,"output_tokens":200,"reasoning_output_tokens":50,"total_tokens":1200},"model_context_window":272000},"rate_limits":null}}`,
		`{"timestamp":"2026-11-30T10:01:00.000Z","type":"turn_context","payload":{"cwd":"/home/dev/src/app","approval_policy":"on-request","model":"gpt-5.3-codex","summary":"auto"}}`,
		`{"timestamp":"2026-11-30T10:01:05.000Z","type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":2500,"cached_input_tokens":1800,"output_tokens":500,"reasoning_output_tokens":100,"total_tokens":3000},"last_token_usage":{"input_tokens":1500,"cached_input_tokens":1200,"output_tokens":300,"reasoning_output_tokens":50,"total_tokens":1800},"model_context_window":272000},"rate_limits":null}}`,
		`{"timestamp":"2026-11-30T10:02:00.000Z","type":"turn_context","payload":{"cwd":"/home/dev/src/app","approval_policy":"on-request","model":"gpt-5.5","summary":"auto"}}`,
		`{"timestamp":"2026-11-30T10:02:05.000Z","type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":4000,"cached_input_tokens":2800,"cache_write_input_tokens":100,"output_tokens":700,"reasoning_output_tokens":150,"total_tokens":4700},"last_token_usage":{"input_tokens":1500,"cached_input_tokens":1000,"output_tokens":200,"reasoning_output_tokens":50,"total_tokens":1700},"model_context_window":272000},"rate_limits":null}}`,
		// truncated last line, as when Codex is still writing the file
		`{"timestamp":"2026-11-30T10:03:05.000Z","type":"event_msg","payload":{"type":"token_count","info":{"total_tok`,
	}, "\n")

	totals := map[string]codexTokenUsage{}
	codexSessionModelUsage(strings.NewReader(rollout), totals)

	assert.Equal(t, map[string]codexTokenUsage{
		"gpt-5.3-codex": {InputTokens: 2500, CachedInputTokens: 1800, OutputTokens: 500, ReasoningOutputTokens: 100},
		"gpt-5.5":       {InputTokens: 1500, CachedInputTokens: 1000, CacheWriteInputTokens: 100, OutputTokens: 200, ReasoningOutputTokens: 50},
	}, totals)

	// A second session adds to the same model.
	codexSessionModelUsage(strings.NewReader(rollout), totals)
	assert.Equal(t, int64(5000), totals["gpt-5.3-codex"].InputTokens)
}
