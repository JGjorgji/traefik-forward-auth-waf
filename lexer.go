package main

import (
	"fmt"
	"net"
	"strings"
)

// Lexer for the Cloudflare-compatible rules language.
//
// Token positions are byte offsets into the source expression and are
// surfaced in startup errors together with the rule name and reason.
//
// String literals:
//   - Quoted strings use " delimiters. The lexer keeps the raw content; the
//     parser decodes it with basic escaping rules (\" and \\), or with regex
//     escaping rules on the right-hand side of `matches`, per Cloudflare
//     documentation.
//   - Raw strings use r"..." or r#+"..."# (0-255 hash characters) and are
//     taken verbatim.

type TokenType int

const (
	TOKEN_LPAREN TokenType = iota
	TOKEN_RPAREN
	TOKEN_NOT
	TOKEN_FIELD
	TOKEN_COMPARISON
	TOKEN_SET_COMPARISON
	TOKEN_STRING
	TOKEN_NUMBER
	TOKEN_LCURLY
	TOKEN_RCURLY
	TOKEN_LOGICAL_OP
	TOKEN_LBRACKET
	TOKEN_RBRACKET
	TOKEN_FUNCTION
	TOKEN_COMMA
	TOKEN_EOF
	TOKEN_IP
	TOKEN_BOOL
	TOKEN_STAR
	TOKEN_RANGE // 1..5 or 198.51.100.3..198.51.100.7
	TOKEN_LIST  // $named_list
	TOKEN_TILDE // reserved: ~ is folded into TOKEN_COMPARISON "matches"
)

type Token struct {
	Type     TokenType
	Value    string
	Position int
	// Quoted is true for "-delimited strings (content still encoded with
	// escapes); false for raw strings and all non-string tokens.
	Quoted bool
}

type Lexer struct {
	input    string
	position int
	tokens   []Token
}

func NewLexer(input string) *Lexer { return &Lexer{input: input} }

func (l *Lexer) addToken(t TokenType, s string, start int) {
	l.tokens = append(l.tokens, Token{Type: t, Value: s, Position: start})
}

// comparisonWords maps lowercase English operator notation to token values.
var comparisonWords = map[string]bool{
	"eq": true, "ne": true, "lt": true, "le": true, "gt": true, "ge": true,
	"contains": true, "wildcard": true, "matches": true,
}

var logicalWords = map[string]bool{"and": true, "or": true, "xor": true}

func isWordChar(c byte) bool {
	return asciiLetter(c) || digit(c) || c == '.' || c == '_' || c == ':' || c == '/'
}

func (l *Lexer) Tokenize() ([]Token, error) {
	if len(l.input) > maxExpressionLength {
		return nil, fmt.Errorf("expression exceeds %d bytes", maxExpressionLength)
	}
	for l.position < len(l.input) {
		c := l.input[l.position]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			l.position++
			continue
		}
		start := l.position
		switch c {
		case '(':
			l.addToken(TOKEN_LPAREN, "(", start)
			l.position++
			continue
		case ')':
			l.addToken(TOKEN_RPAREN, ")", start)
			l.position++
			continue
		case '{':
			l.addToken(TOKEN_LCURLY, "{", start)
			l.position++
			continue
		case '}':
			l.addToken(TOKEN_RCURLY, "}", start)
			l.position++
			continue
		case '[':
			l.addToken(TOKEN_LBRACKET, "[", start)
			l.position++
			continue
		case ']':
			l.addToken(TOKEN_RBRACKET, "]", start)
			l.position++
			continue
		case ',':
			l.addToken(TOKEN_COMMA, ",", start)
			l.position++
			continue
		case '*':
			l.addToken(TOKEN_STAR, "*", start)
			l.position++
			continue
		case '~':
			// C-like regex operator; equivalent to the English `matches`.
			l.addToken(TOKEN_COMPARISON, "matches", start)
			l.position++
			continue
		case '$':
			l.position++
			nameStart := l.position
			for l.position < len(l.input) && isListNameChar(l.input[l.position]) {
				l.position++
			}
			name := l.input[nameStart:l.position]
			if name == "" {
				return nil, fmt.Errorf("empty list reference at byte %d; list names use lowercase letters, digits and underscores", start)
			}
			l.addToken(TOKEN_LIST, name, start)
			continue
		case '"':
			s, err := l.readQuotedString()
			if err != nil {
				return nil, err
			}
			l.addToken(TOKEN_STRING, s, start)
			l.tokens[len(l.tokens)-1].Quoted = true
			continue
		}
		if c == 'r' && l.position+1 < len(l.input) &&
			(l.input[l.position+1] == '"' || l.input[l.position+1] == '#') {
			s, err := l.readRawString()
			if err != nil {
				return nil, err
			}
			l.addToken(TOKEN_STRING, s, start)
			continue
		}
		if strings.ContainsRune("=!&|^<>", rune(c)) {
			l.position++
			if l.position < len(l.input) &&
				(l.input[l.position] == '=' || l.input[l.position] == c && strings.ContainsRune("&|^", rune(c))) {
				l.position++
			}
			symbol := l.input[start:l.position]
			names := map[string]string{
				"==": "eq", "!=": "ne", "<": "lt", "<=": "le", ">": "gt", ">=": "ge",
				"!": "not", "&&": "and", "||": "or", "^^": "xor",
			}
			word, ok := names[symbol]
			if !ok {
				return nil, fmt.Errorf("unsupported operator %q at byte %d", symbol, start)
			}
			t := TOKEN_COMPARISON
			if word == "not" {
				t = TOKEN_NOT
			}
			if logicalWords[word] {
				t = TOKEN_LOGICAL_OP
			}
			l.addToken(t, word, start)
			continue
		}
		if asciiLetter(c) || digit(c) || c == ':' {
			for l.position < len(l.input) && isWordChar(l.input[l.position]) {
				l.position++
			}
			word := l.input[start:l.position]
			if err := l.classifyWord(word, start); err != nil {
				return nil, err
			}
			continue
		}
		if c == '-' && l.position+1 < len(l.input) && digit(l.input[l.position+1]) {
			// Negative integer literal (Cloudflare integers are signed).
			l.position++
			for l.position < len(l.input) && digit(l.input[l.position]) {
				l.position++
			}
			// Extend to a negative integer range such as -10..-1.
			if strings.HasPrefix(l.input[l.position:], "..") {
				rest := l.position
				for rest < len(l.input) && (isWordChar(l.input[rest]) || l.input[rest] == '-') {
					rest++
				}
				if word := l.input[start:rest]; word != "" {
					if _, _, err := parseIntegerRange(word); err == nil {
						l.position = rest
						l.addToken(TOKEN_RANGE, word, start)
						continue
					}
				}
			}
			l.addToken(TOKEN_NUMBER, l.input[start:l.position], start)
			continue
		}
		return nil, fmt.Errorf("unexpected character %q at byte %d", c, l.position)
	}
	l.addToken(TOKEN_EOF, "", l.position)
	return l.tokens, nil
}

func isListNameChar(c byte) bool {
	return c >= 'a' && c <= 'z' || digit(c) || c == '_'
}

func (l *Lexer) classifyWord(word string, start int) error {
	switch word {
	case "not":
		l.addToken(TOKEN_NOT, word, start)
		return nil
	case "and", "or", "xor":
		l.addToken(TOKEN_LOGICAL_OP, word, start)
		return nil
	case "eq", "ne", "lt", "le", "gt", "ge", "contains", "wildcard", "matches":
		l.addToken(TOKEN_COMPARISON, word, start)
		return nil
	case "strict":
		l.addToken(TOKEN_COMPARISON, word, start)
		return nil
	case "in":
		l.addToken(TOKEN_SET_COMPARISON, word, start)
		return nil
	case "true", "false":
		l.addToken(TOKEN_BOOL, word, start)
		return nil
	}
	if _, ok := functionSignatures[word]; ok {
		l.addToken(TOKEN_FUNCTION, word, start)
		return nil
	}
	if _, ok := fields[word]; ok {
		l.addToken(TOKEN_FIELD, word, start)
		return nil
	}
	// Explicit ranges: 1..5 or 198.51.100.3..198.51.100.7
	if strings.Contains(word, "..") {
		if _, _, err := parseIntegerRange(word); err == nil {
			l.addToken(TOKEN_RANGE, word, start)
			return nil
		}
		if _, _, err := parseIPRange(word); err == nil {
			l.addToken(TOKEN_RANGE, word, start)
			return nil
		}
		return fmt.Errorf("invalid range %q at byte %d", word, start)
	}
	if isAllDigits(word) {
		l.addToken(TOKEN_NUMBER, word, start)
		return nil
	}
	if strings.Contains(word, "/") {
		// Only membership sets may consume these as networks.
		if _, subnet, err := net.ParseCIDR(word); err == nil && subnet != nil {
			l.addToken(TOKEN_IP, word, start)
			return nil
		}
	}
	if strings.ContainsAny(word, ":.") {
		// The validator handles quoted IPs in IP contexts.
		if net.ParseIP(word) != nil {
			l.addToken(TOKEN_IP, word, start)
			return nil
		}
	}
	return fmt.Errorf("unknown field, function or literal %q at byte %d", word, start)
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !digit(s[i]) {
			return false
		}
	}
	return true
}

// readQuotedString scans a "-delimited string and returns its raw content.
// Backslashes suppress the meaning of the following character while scanning
// so that \" does not terminate the string; decoding happens in the parser.
func (l *Lexer) readQuotedString() (string, error) {
	open := l.position
	l.position++ // skip opening quote
	var b strings.Builder
	for l.position < len(l.input) {
		c := l.input[l.position]
		if c == '\\' {
			if l.position+1 >= len(l.input) {
				break
			}
			b.WriteByte(c)
			b.WriteByte(l.input[l.position+1])
			l.position += 2
			continue
		}
		if c == '"' {
			l.position++
			return b.String(), nil
		}
		b.WriteByte(c)
		l.position++
	}
	return "", fmt.Errorf("unterminated string starting at byte %d", open)
}

// readRawString scans r"...", r#"..."#, ... with up to 255 hash characters.
func (l *Lexer) readRawString() (string, error) {
	start := l.position
	l.position++ // skip 'r'
	hashes := 0
	for l.position < len(l.input) && l.input[l.position] == '#' {
		hashes++
		if hashes > 255 {
			return "", fmt.Errorf("raw string at byte %d uses more than 255 hash delimiters", start)
		}
		l.position++
	}
	if l.position >= len(l.input) || l.input[l.position] != '"' {
		return "", fmt.Errorf("invalid raw string at byte %d", start)
	}
	l.position++
	// Content starts after the opening quote.
	contentStart := l.position
	closing := "\"" + strings.Repeat("#", hashes)
	for l.position < len(l.input) {
		if strings.HasPrefix(l.input[l.position:], closing) {
			content := l.input[contentStart:l.position]
			l.position += len(closing)
			return content, nil
		}
		l.position++
	}
	return "", fmt.Errorf("unterminated raw string at byte %d", start)
}
