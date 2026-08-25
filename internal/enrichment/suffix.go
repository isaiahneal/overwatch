package enrichment

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

const DefaultMaxPublicSuffixRules = 250_000

// SuffixDatabase is an immutable, bounded Public Suffix List matcher. It
// implements the normal, wildcard, and exception rule semantics from the PSL
// algorithm without performing any network access.
type SuffixDatabase struct {
	exact      map[string]struct{}
	wildcard   map[string]struct{}
	exceptions map[string]struct{}
	rules      int
}

func ParsePublicSuffixList(reader io.Reader, maximumRules int) (*SuffixDatabase, error) {
	if maximumRules < 1 || maximumRules > DefaultMaxPublicSuffixRules {
		return nil, fmt.Errorf("public suffix rule maximum must be between 1 and %d", DefaultMaxPublicSuffixRules)
	}
	database := &SuffixDatabase{
		exact:      make(map[string]struct{}),
		wildcard:   make(map[string]struct{}),
		exceptions: make(map[string]struct{}),
	}
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 4096), 64<<10)
	for lineNumber := 1; scanner.Scan(); lineNumber++ {
		raw := scanner.Text()
		if !utf8.ValidString(raw) {
			return nil, fmt.Errorf("public suffix line %d is not valid UTF-8", lineNumber)
		}
		value := strings.TrimSpace(raw)
		if value == "" || strings.HasPrefix(value, "//") {
			continue
		}
		if comment := strings.Index(value, " //"); comment >= 0 {
			value = strings.TrimSpace(value[:comment])
		}
		if value == "" {
			continue
		}
		if len(strings.Fields(value)) != 1 {
			return nil, fmt.Errorf("public suffix line %d contains whitespace inside a rule", lineNumber)
		}
		kind := "exact"
		rule := value
		if strings.HasPrefix(rule, "!") {
			kind = "exception"
			rule = strings.TrimPrefix(rule, "!")
		} else if strings.HasPrefix(rule, "*.") {
			kind = "wildcard"
			rule = strings.TrimPrefix(rule, "*.")
		}
		rule, err := normalizeSuffixRule(rule)
		if err != nil {
			return nil, fmt.Errorf("public suffix line %d: %w", lineNumber, err)
		}
		var target map[string]struct{}
		switch kind {
		case "wildcard":
			target = database.wildcard
		case "exception":
			target = database.exceptions
		default:
			target = database.exact
		}
		if _, duplicate := target[rule]; duplicate {
			return nil, fmt.Errorf("public suffix line %d duplicates an earlier rule", lineNumber)
		}
		target[rule] = struct{}{}
		database.rules++
		if database.rules > maximumRules {
			return nil, fmt.Errorf("public suffix dataset exceeds %d rules", maximumRules)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan public suffix dataset: %w", err)
	}
	if database.rules == 0 {
		return nil, errors.New("public suffix dataset contains no rules")
	}
	return database, nil
}

func normalizeSuffixRule(raw string) (string, error) {
	if raw == "" || strings.ContainsAny(raw, "*!") || strings.HasPrefix(raw, ".") || strings.HasSuffix(raw, ".") {
		return "", errors.New("invalid public suffix rule")
	}
	ascii, err := idna.Lookup.ToASCII(raw)
	if err != nil {
		return "", fmt.Errorf("invalid internationalized domain: %w", err)
	}
	ascii = strings.ToLower(ascii)
	if len(ascii) == 0 || len(ascii) > 253 {
		return "", errors.New("public suffix rule is outside the DNS length bound")
	}
	for _, label := range strings.Split(ascii, ".") {
		if len(label) == 0 || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", errors.New("public suffix rule contains an invalid DNS label")
		}
	}
	return ascii, nil
}

func (database *SuffixDatabase) Len() int {
	if database == nil {
		return 0
	}
	return database.rules
}

// PublicSuffix returns the prevailing suffix for an already-normalized ASCII
// hostname. Managed lists do not retain ICANN/private section comments, so the
// second result is intentionally false.
func (database *SuffixDatabase) PublicSuffix(domain string) (string, bool) {
	if database == nil {
		return "", false
	}
	labels := strings.Split(strings.ToLower(strings.TrimSuffix(domain, ".")), ".")
	if len(labels) == 0 {
		return "", false
	}
	for index := 0; index < len(labels); index++ {
		candidate := strings.Join(labels[index:], ".")
		if _, matched := database.exceptions[candidate]; matched {
			if index+1 >= len(labels) {
				return labels[len(labels)-1], false
			}
			return strings.Join(labels[index+1:], "."), false
		}
	}
	best := labels[len(labels)-1] // implicit "*" rule
	bestLabels := 1
	for index := 0; index < len(labels); index++ {
		candidate := strings.Join(labels[index:], ".")
		if _, matched := database.exact[candidate]; matched {
			count := len(labels) - index
			if count > bestLabels {
				best, bestLabels = candidate, count
			}
		}
		if index > 0 {
			if _, matched := database.wildcard[candidate]; matched {
				count := len(labels) - index + 1
				if count > bestLabels {
					best, bestLabels = strings.Join(labels[index-1:], "."), count
				}
			}
		}
	}
	return best, false
}
