schema_version = 1

project {
  license          = "BUSL-1.1"
  copyright_holder = "Mondoo, Inc."
  copyright_year   = 2024

  # (OPTIONAL) A list of globs that should not have copyright/license headers.
  # Supports doublestar glob patterns for more flexibility in defining which
  # files or folders should be ignored
  header_ignore = [
    "**/*.tf",
    "**/testdata/**",
    "**/*.pb.go",
    "**/*.gen.go",
    "**/*_string.go",
    ".git/**",
    # Local agent checkouts have their own source trees and license checks.
    ".claude/worktrees/**",
    "providers-sdk/v1/mqlr/lrcore/lr_test.go",
    "AGENTS.md",
    "CLAUDE.md",
  ]
}
