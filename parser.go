package main

import (
	"fmt"
	"strings"
)

// Parser for the Cloudflare-compatible rules language.
//
// Precedence follows Cloudflare documentation: `not` binds tightest, then
// `and`, then `xor`, then `or` (lowest). Parentheses group; `!`, `&&`, `^^`
// and `||` alias the English operators.
//
// The parser consumes the complete token stream: trailing tokens are always
// an error, and every literal/operator shape is checked before the rule can
// serve traffic.

type Parser struct {
	tokens          []Token
	position, depth int
}

func NewParser(tokens []Token) *Parser { return &Parser{tokens: tokens} }

func (p *Parser) current() Token {
	if p.position >= len(p.tokens) {
		return Token{Type: TOKEN_EOF}
	}
	return p.tokens[p.position]
}

func (p *Parser) advance() { p.position++ }

func (p *Parser) expect(t TokenType) error {
	if p.current().Type != t {
		return fmt.Errorf("unexpected token %q at byte %d", p.current().Value, p.current().Position)
	}
	p.advance()
	return nil
}

func (p *Parser) Parse() (Node, error) {
	n, err := p.parseExpr()
	if err == nil && p.current().Type != TOKEN_EOF {
		return Node{}, fmt.Errorf("trailing token %q at byte %d", p.current().Value, p.current().Position)
	}
	return n, err
}

func (p *Parser) parseExpr() (Node, error) { return p.parseLogical(0) }

// parseLogical builds the precedence chain or (0) < xor (1) < and (2).
func (p *Parser) parseLogical(level int) (Node, error) {
	if level == 3 {
		return p.parseUnary()
	}
	ops := []string{"or", "xor", "and"}
	left, err := p.parseLogical(level + 1)
	if err != nil {
		return Node{}, err
	}
	for p.current().Type == TOKEN_LOGICAL_OP && p.current().Value == ops[level] {
		op := p.current().Value
		p.advance()
		right, err := p.parseLogical(level + 1)
		if err != nil {
			return Node{}, err
		}
		left = Node{Type: NODE_COMPOUND, Children: []Node{left, {Type: NODE_EXPRESSION, Value: op}, right}}
	}
	return left, nil
}

func (p *Parser) enter() error {
	p.depth++
	if p.depth > maxExpressionDepth {
		return fmt.Errorf("expression nesting exceeds %d", maxExpressionDepth)
	}
	return nil
}

func (p *Parser) parseUnary() (Node, error) {
	if err := p.enter(); err != nil {
		return Node{}, err
	}
	defer func() { p.depth-- }()
	if p.current().Type == TOKEN_NOT {
		p.advance()
		n, err := p.parseUnary()
		if err != nil {
			return Node{}, err
		}
		return Node{Type: NODE_NOT, Children: []Node{n}, Position: p.current().Position}, nil
	}
	if p.current().Type == TOKEN_LPAREN {
		p.advance()
		n, err := p.parseExpr()
		if err != nil {
			return Node{}, err
		}
		return n, p.expect(TOKEN_RPAREN)
	}
	return p.parseComparison()
}

// stringDecodeMode selects the escaping rules applied to quoted strings.
type stringDecodeMode int

const (
	decodeBasic stringDecodeMode = iota
	decodeRegex
)

func (p *Parser) parseComparison() (Node, error) {
	source, err := p.parseOperand(decodeBasic)
	if err != nil {
		return Node{}, err
	}
	tok := p.current()
	if tok.Type != TOKEN_COMPARISON && tok.Type != TOKEN_SET_COMPARISON {
		// A bare operand: only boolean fields/literals/functions are valid.
		return source, nil
	}
	p.advance()
	op := tok.Value
	if op == "strict" {
		if p.current().Type != TOKEN_COMPARISON || p.current().Value != "wildcard" {
			return Node{}, fmt.Errorf("expected wildcard after strict at byte %d", p.current().Position)
		}
		p.advance()
		op = "strict wildcard"
	}
	mode := decodeBasic
	if op == "matches" {
		mode = decodeRegex
	}
	var target Node
	if op == "in" {
		if p.current().Type == TOKEN_LIST {
			target = Node{Type: NODE_LIST_REF, Value: p.current().Value, Position: p.current().Position}
			p.advance()
		} else {
			target, err = p.parseSet()
		}
	} else {
		target, err = p.parseOperand(mode)
	}
	if err != nil {
		return Node{}, err
	}
	stmt := Node{
		Type:     NODE_STATEMENT,
		Value:    source.Value + " " + op,
		Source:   &source,
		Operator: op,
		Children: []Node{target},
		Position: tok.Position,
	}
	return Node{Type: NODE_EXPRESSION, Children: []Node{stmt}, Position: source.Position}, nil
}

func (p *Parser) parseOperand(mode stringDecodeMode) (Node, error) {
	tok := p.current()
	p.advance()
	var n Node
	switch tok.Type {
	case TOKEN_STRING:
		decoded, err := decodeStringLiteral(tok, mode)
		if err != nil {
			return Node{}, err
		}
		n = Node{Type: NODE_EXPRESSION, Value: decoded, LiteralType: typeString, IsLiteral: true, Position: tok.Position}
	case TOKEN_NUMBER:
		n = Node{Type: NODE_EXPRESSION, Value: tok.Value, LiteralType: typeNumber, IsLiteral: true, Position: tok.Position}
	case TOKEN_IP:
		n = Node{Type: NODE_EXPRESSION, Value: tok.Value, LiteralType: typeIP, IsLiteral: true, Position: tok.Position}
	case TOKEN_RANGE:
		n = Node{Type: NODE_EXPRESSION, Value: tok.Value, IsLiteral: true, Position: tok.Position}
		n.IsRange = true
	case TOKEN_BOOL:
		n = Node{Type: NODE_BOOL, Value: tok.Value, Position: tok.Position}
	case TOKEN_FIELD:
		def, ok := fields[tok.Value]
		if !ok {
			return Node{}, fmt.Errorf("unknown field %q at byte %d", tok.Value, tok.Position)
		}
		n = Node{Type: NODE_FIELD, Value: tok.Value, Position: tok.Position}
		if def.kind == typeMap && p.current().Type == TOKEN_LBRACKET {
			// Map access with a key: field["key"]. Bare map fields are only
			// valid as the first argument of has_key; the validator rejects
			// every other bare-map use.
			p.advance() // '['
			key := p.current()
			if key.Type != TOKEN_STRING || key.Value == "" {
				return Node{}, fmt.Errorf("map key must be a nonempty string at byte %d", key.Position)
			}
			if tok.Value == HttpRequestHeaders && key.Value != strings.ToLower(key.Value) {
				return Node{}, fmt.Errorf("header map key must be lowercase; got %q at byte %d", key.Value, key.Position)
			}
			p.advance()
			if err := p.expect(TOKEN_RBRACKET); err != nil {
				return Node{}, err
			}
			n = Node{Type: NODE_HEADER_ACCESS, Value: key.Value, Field: tok.Value, Position: tok.Position}
		}
	case TOKEN_FUNCTION:
		if err := p.expect(TOKEN_LPAREN); err != nil {
			return Node{}, err
		}
		if err := p.enter(); err != nil {
			return Node{}, err
		}
		defer func() { p.depth-- }()
		n = Node{Type: NODE_FUNCTION_CALL, Value: tok.Value, Position: tok.Position}
		if p.current().Type != TOKEN_RPAREN {
			for {
				arg, err := p.parseExpr()
				if err != nil {
					return Node{}, err
				}
				n.Children = append(n.Children, arg)
				if p.current().Type != TOKEN_COMMA {
					break
				}
				p.advance()
			}
		}
		if err := p.expect(TOKEN_RPAREN); err != nil {
			return Node{}, err
		}
	default:
		return Node{}, fmt.Errorf("expected field, literal or function, got %q at byte %d", tok.Value, tok.Position)
	}
	// Indexed access: [n] or [*]
	for p.current().Type == TOKEN_LBRACKET {
		idxTok := p.current()
		p.advance()
		idx := p.current()
		if idx.Type != TOKEN_NUMBER && idx.Type != TOKEN_STAR {
			return Node{}, fmt.Errorf("array index must be an integer or * at byte %d", idx.Position)
		}
		p.advance()
		if err := p.expect(TOKEN_RBRACKET); err != nil {
			return Node{}, err
		}
		n = Node{Type: NODE_ARRAY_ACCESS, Index: idx.Value, Children: []Node{n}, Position: idxTok.Position}
	}
	return n, nil
}

func (p *Parser) parseSet() (Node, error) {
	if err := p.expect(TOKEN_LCURLY); err != nil {
		return Node{}, err
	}
	n := Node{Type: NODE_EXPRESSION, Value: "set", Position: p.current().Position}
	count := 0
	for p.current().Type != TOKEN_RCURLY {
		if p.current().Type == TOKEN_EOF {
			return Node{}, fmt.Errorf("unterminated inline set starting before byte %d", n.Position)
		}
		t := p.current()
		if t.Type != TOKEN_STRING && t.Type != TOKEN_NUMBER && t.Type != TOKEN_IP && t.Type != TOKEN_RANGE {
			return Node{}, fmt.Errorf("sets contain only literals at byte %d", t.Position)
		}
		count++
		if count > maxInlineSetElements {
			return Node{}, fmt.Errorf("inline set exceeds %d elements", maxInlineSetElements)
		}
		item, err := p.parseOperand(decodeBasic)
		if err != nil {
			return Node{}, err
		}
		if item.Type != NODE_EXPRESSION {
			return Node{}, fmt.Errorf("set elements must be literals at byte %d", t.Position)
		}
		n.Children = append(n.Children, item)
	}
	p.advance()
	return n, nil
}

// decodeStringLiteral applies the escaping rules documented by Cloudflare:
// basic rules outside regex context (only \" and \\ are valid escapes) and
// regex escaping rules on the right-hand side of `matches`.
func decodeStringLiteral(tok Token, mode stringDecodeMode) (string, error) {
	if !tok.Quoted {
		return tok.Value, nil // raw strings are verbatim
	}
	raw := tok.Value
	if mode == decodeRegex {
		var b strings.Builder
		b.Grow(len(raw))
		for i := 0; i < len(raw); i++ {
			c := raw[i]
			if c == '\\' {
				if i+1 >= len(raw) {
					return "", fmt.Errorf("dangling escape at byte %d", tok.Position)
				}
				next := raw[i+1]
				if next == '"' {
					b.WriteByte('"')
				} else {
					// Pass the escape through to the regex engine.
					b.WriteByte('\\')
					b.WriteByte(next)
				}
				i++
				continue
			}
			b.WriteByte(c)
		}
		return b.String(), nil
	}
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == '\\' {
			if i+1 >= len(raw) {
				return "", fmt.Errorf("dangling escape at byte %d", tok.Position)
			}
			next := raw[i+1]
			if next != '\\' && next != '"' {
				return "", fmt.Errorf("unsupported string escape \\%c at byte %d; use a raw string for literal backslashes", next, tok.Position)
			}
			b.WriteByte(next)
			i++
			continue
		}
		b.WriteByte(c)
	}
	return b.String(), nil
}
