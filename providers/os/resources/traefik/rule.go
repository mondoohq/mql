// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package traefik

import (
	"errors"
	"slices"
	"strings"
)

// Alternative is one way a router's rule can match a request.
type Alternative struct {
	// Hosts are the host names the alternative requires the request to be
	// for, in lowercase; a HostRegexp is `~` followed by its expression. Nil
	// when it matches any host.
	Hosts []string
	// HostOnly is set when the alternative tests nothing but the host, so a
	// request for `/` on the host matches it. PathPrefix(`/`) tests nothing.
	HostOnly bool
}

// maxAlternatives bounds how many alternatives a rule expands to, since an
// `&&` of `||` groups multiplies them.
const maxAlternatives = 256

// RuleAlternatives reads a router rule, matchers such as Host(`a`) and
// PathPrefix(`/api`) joined with &&, || and !, with parentheses, into the
// alternatives it matches. A negated matcher matches requests for hosts it
// does not name, so it counts as matching any host with another condition.
func RuleAlternatives(rule string) ([]Alternative, error) {
	p := &ruleParser{tokens: tokenizeRule(rule)}
	if p.tokens == nil {
		return nil, errors.New("traefik rule: cannot read " + rule)
	}
	alts, err := p.or()
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.tokens) {
		return nil, errors.New("traefik rule: unexpected " + p.tokens[p.pos].text)
	}
	return alts, nil
}

type ruleToken struct {
	text string
	// args are a matcher's arguments; nil for an operator.
	args []string
}

// tokenizeRule splits a rule into matchers with their arguments and the
// operators between them. It returns nil when the rule cannot be read.
func tokenizeRule(rule string) []ruleToken {
	var tokens []ruleToken
	s := rule
	for {
		s = strings.TrimSpace(s)
		if s == "" {
			return tokens
		}
		switch {
		case strings.HasPrefix(s, "&&"), strings.HasPrefix(s, "||"):
			tokens = append(tokens, ruleToken{text: s[:2]})
			s = s[2:]
			continue
		case s[0] == '!' || s[0] == '(' || s[0] == ')':
			tokens = append(tokens, ruleToken{text: s[:1]})
			s = s[1:]
			continue
		}

		end := strings.IndexByte(s, '(')
		if end <= 0 {
			return nil
		}
		name := strings.TrimSpace(s[:end])
		s = s[end+1:]
		tok := ruleToken{text: name, args: []string{}}
		for {
			s = strings.TrimSpace(s)
			if s == "" {
				return nil
			}
			if s[0] == ')' {
				s = s[1:]
				break
			}
			if s[0] == ',' {
				s = s[1:]
				continue
			}
			quote := s[0]
			if quote != '`' && quote != '"' {
				return nil
			}
			closing := strings.IndexByte(s[1:], quote)
			if closing < 0 {
				return nil
			}
			tok.args = append(tok.args, s[1:closing+1])
			s = s[closing+2:]
		}
		tokens = append(tokens, tok)
	}
}

type ruleParser struct {
	tokens []ruleToken
	pos    int
}

func (p *ruleParser) peek() string {
	if p.pos < len(p.tokens) && p.tokens[p.pos].args == nil {
		return p.tokens[p.pos].text
	}
	return ""
}

func (p *ruleParser) or() ([]Alternative, error) {
	alts, err := p.and()
	if err != nil {
		return nil, err
	}
	for p.peek() == "||" {
		p.pos++
		more, err := p.and()
		if err != nil {
			return nil, err
		}
		alts = append(alts, more...)
	}
	return alts, nil
}

func (p *ruleParser) and() ([]Alternative, error) {
	alts, err := p.unary()
	if err != nil {
		return nil, err
	}
	for p.peek() == "&&" {
		p.pos++
		more, err := p.unary()
		if err != nil {
			return nil, err
		}
		var joined []Alternative
		for _, a := range alts {
			for _, b := range more {
				if j, ok := joinAlternatives(a, b); ok && len(joined) < maxAlternatives {
					joined = append(joined, j)
				}
			}
		}
		alts = joined
	}
	return alts, nil
}

// joinAlternatives is the alternative matching both a and b. It reports false
// when no host satisfies both.
func joinAlternatives(a, b Alternative) (Alternative, bool) {
	j := Alternative{HostOnly: a.HostOnly && b.HostOnly}
	switch {
	case a.Hosts == nil:
		j.Hosts = b.Hosts
	case b.Hosts == nil:
		j.Hosts = a.Hosts
	default:
		for _, h := range a.Hosts {
			if slices.Contains(b.Hosts, h) {
				j.Hosts = append(j.Hosts, h)
			}
		}
		if j.Hosts == nil {
			return Alternative{}, false
		}
	}
	return j, true
}

func (p *ruleParser) unary() ([]Alternative, error) {
	if p.pos >= len(p.tokens) {
		return nil, errors.New("traefik rule: unexpected end")
	}
	tok := p.tokens[p.pos]
	p.pos++
	if tok.args != nil {
		return []Alternative{matcherAlternative(tok.text, tok.args)}, nil
	}
	switch tok.text {
	case "!":
		if _, err := p.unary(); err != nil {
			return nil, err
		}
		return []Alternative{{}}, nil
	case "(":
		alts, err := p.or()
		if err != nil {
			return nil, err
		}
		if p.peek() != ")" {
			return nil, errors.New("traefik rule: missing )")
		}
		p.pos++
		return alts, nil
	}
	return nil, errors.New("traefik rule: unexpected " + tok.text)
}

// matcherAlternative is what one matcher matches.
func matcherAlternative(name string, args []string) Alternative {
	switch strings.ToLower(name) {
	case "host", "hostheader":
		var hosts []string
		for _, a := range args {
			if h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(a)), "."); h != "" && !slices.Contains(hosts, h) {
				hosts = append(hosts, h)
			}
		}
		return Alternative{Hosts: hosts, HostOnly: true}
	case "hostregexp":
		var hosts []string
		for _, a := range args {
			hosts = append(hosts, "~"+a)
		}
		return Alternative{Hosts: hosts, HostOnly: true}
	case "pathprefix":
		if len(args) == 1 && args[0] == "/" {
			return Alternative{HostOnly: true}
		}
	}
	return Alternative{}
}
