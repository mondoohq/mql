// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package planner reads compiled MQL before it runs.
//
// A program of the vm (exec/vm) is flat: every value is a slot, every
// resource the query names is in one table, and what can be skipped is
// behind a jump. So a program can be asked what it will do without running
// it, and that is what this package does:
//
//   - Roots lists the resources a program reads, and Partition and Spread
//     use that to put the queries of one asset on several connections, so
//     that queries reading the same resource share a connection.
//   - Unconditional lists the resources a program reads whatever the data
//     is.
//   - Verify reports what a program does that its author probably did not
//     mean.
//
// Nothing here runs a query or talks to a provider, and nothing in mql calls
// this package yet: it is for the callers that schedule queries.
package planner
