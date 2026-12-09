// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package mqlc

import (
	"strings"

	"github.com/alecthomas/participle/lexer"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/mqlc/parser"
)

// CompileGate compiles the gate of a query: its leading parts that compile
// with the schema of conf. The parts of a query are its statements and the
// sides of an `&&` at the top level of a statement. A query is true only when
// all of its parts are true, so when the gate is false, the query is false
// too.
//
// A client that cannot compile a query, because a later part reads a provider
// that is not installed, can run the gate with the providers that it has. It
// needs the provider only when the gate is true.
//
// The gate never has all parts of the query. CompileGate returns nil when the
// query has one part, or when its first part does not compile.
func CompileGate(input string, props PropsHandler, conf CompilerConfig) *llx.CodeBundle {
	parts := conjuncts(input)
	n := 0
	for n < len(parts)-1 {
		if _, err := Compile(parts[n], props, conf); err != nil {
			break
		}
		n++
	}
	if n == 0 {
		return nil
	}
	res, err := Compile(strings.Join(parts[:n], "\n"), props, conf)
	if err != nil {
		return nil
	}
	return res
}

var conjunctLexer = lexer.Must(lexer.Regexp(parser.LexerRegex))

// conjuncts returns the parts of src that must all be true for src to be
// true, in the order of the text. A part is a statement, or a side of an `&&`
// at the top level of a statement.
//
// A statement is split at its top-level `&&` only when it has no other
// operator at the top level that binds more loosely than `&&` (`||` or the
// assignment `=`). So `a == 1 && b` gives `a == 1` and `b`, but
// `a && b || c` stays one part, because it means `(a && b) || c`. An `&&` in
// parentheses, a block, a list or the arguments of a call is not at the top
// level.
//
// It returns src as the only part when src does not parse, or when it cannot
// find the parts with certainty.
func conjuncts(src string) []string {
	ast, err := parser.Parse(src)
	if err != nil || len(ast.Expressions) == 0 {
		return []string{src}
	}
	toks, err := conjunctTokens(src)
	if err != nil || len(toks) == 0 {
		return []string{src}
	}
	statements := splitStatements(src, toks, len(ast.Expressions))
	if statements == nil {
		return []string{src}
	}

	var res []string
	for _, statement := range statements {
		for _, part := range splitAnd(src, statement) {
			res = append(res, src[part[0].start:part[len(part)-1].end])
		}
	}
	return res
}

// conjunctToken is a token of src without comments, with its place in src
// and its bracket depth.
type conjunctToken struct {
	value      string
	start, end int
	depth      int
	call       bool // ( [ { ) ] }
}

// conjunctTokens lexes src. It merges `&&`, `||` and the other operators
// that the lexer emits as two tokens, as the parser reads them.
func conjunctTokens(src string) ([]conjunctToken, error) {
	lex, err := conjunctLexer.Lex(strings.NewReader(src))
	if err != nil {
		return nil, err
	}
	var res []conjunctToken
	depth := 0
	for {
		t, err := lex.Next()
		if err != nil {
			return nil, err
		}
		if t.EOF() {
			return res, nil
		}
		if t.Type == parser.Comment {
			continue
		}
		tok := conjunctToken{value: t.Value, start: t.Pos.Offset, end: t.Pos.Offset + len(t.Value), call: t.Type == parser.CallType}
		if tok.call && strings.ContainsAny(t.Value, ")]}") {
			depth--
		}
		tok.depth = depth
		if tok.call && strings.ContainsAny(t.Value, "([{") {
			depth++
		}
		if t.Type == parser.Op && len(res) > 0 {
			last := &res[len(res)-1]
			if !last.call && len(last.value) == 1 && isTwoCharOp(last.value+t.Value) && last.end == tok.start {
				last.value += t.Value
				last.end = tok.end
				continue
			}
		}
		res = append(res, tok)
	}
}

func isTwoCharOp(op string) bool {
	switch op {
	case "&&", "||", "==", "!=", "=~", "!~", "<=", ">=":
		return true
	}
	return false
}

// splitStatements returns the tokens of each statement of src. count is the
// number of statements that the parser finds. A statement ends at a `;` or a
// line break at the top level, but only where the text before it parses as
// one statement and the text after it parses as the other statements: a
// statement can continue on the next line. It returns nil when it does not
// find count statements.
func splitStatements(src string, toks []conjunctToken, count int) [][]conjunctToken {
	var res [][]conjunctToken
	first := 0
	for i := 1; i < len(toks) && len(res) < count-1; i++ {
		if toks[i].depth != 0 || !isStatementBreak(src, toks[i-1], toks[i]) {
			continue
		}
		end := i
		if toks[i-1].value == ";" {
			end = i - 1
		}
		if end == first {
			continue
		}
		before := src[toks[first].start:toks[end-1].end]
		after := src[toks[i].start:]
		if statementCount(before) != 1 || statementCount(after) != count-len(res)-1 {
			continue
		}
		res = append(res, toks[first:end])
		first = i
	}
	last := toks[first:]
	if len(last) > 0 && last[len(last)-1].value == ";" {
		last = last[:len(last)-1]
	}
	res = append(res, last)
	if len(res) != count {
		return nil
	}
	return res
}

func isStatementBreak(src string, prev conjunctToken, next conjunctToken) bool {
	return prev.value == ";" || strings.Contains(src[prev.end:next.start], "\n")
}

// statementCount returns the number of statements in src, or -1 when src
// does not parse.
func statementCount(src string) int {
	ast, err := parser.Parse(src)
	if err != nil {
		return -1
	}
	return len(ast.Expressions)
}

// splitAnd returns the sides of the top-level `&&` of a statement, or the
// statement as one part.
func splitAnd(src string, statement []conjunctToken) [][]conjunctToken {
	whole := [][]conjunctToken{statement}
	var res [][]conjunctToken
	first := 0
	for i, tok := range statement {
		if tok.depth != 0 || tok.call {
			continue
		}
		switch tok.value {
		case "||", "=", "if", "else", "return", "switch":
			return whole
		case "&&":
			if i == first {
				return whole
			}
			res = append(res, statement[first:i])
			first = i + 1
		}
	}
	if first >= len(statement) {
		return whole
	}
	res = append(res, statement[first:])
	for _, part := range res {
		if statementCount(src[part[0].start:part[len(part)-1].end]) != 1 {
			return whole
		}
	}
	return res
}
