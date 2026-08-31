package foundrylab

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/isaiahneal/overwatch/pkg/contracts"
)

const sourcePageLimit = 200

var errRecordLimit = errors.New("export record limit reached")

type collectionMeta struct {
	Name             string
	Endpoint         string
	Pages            int
	Complete         bool
	PartialReason    string
	Omitted          int
	FirstRecordTime  string
	LastRecordTime   string
	ProjectionNotice string
}

type recordBudget struct {
	maximum int
	used    int
}

func (budget *recordBudget) take(weight int) error {
	if weight < 1 || budget.used > budget.maximum-weight {
		return errRecordLimit
	}
	budget.used += weight
	return nil
}

func fetchCursorPages[T any](
	ctx context.Context,
	source Source,
	endpoint string,
	meta *collectionMeta,
	budget *recordBudget,
	idOf func(T) string,
	shortPageRequired bool,
	recordWeight int,
) ([]T, error) {
	items := []T{}
	seenRecords := map[string][]byte{}
	seenCursors := map[string]bool{}
	cursor := ""
	for {
		if err := ctx.Err(); err != nil {
			return items, err
		}
		requestPath, err := pagePath(endpoint, cursor)
		if err != nil {
			return items, err
		}
		var page contracts.Page[T]
		if err := source.GetJSON(ctx, requestPath, &page); err != nil {
			return items, fmt.Errorf("fetch %s page %d: %w", meta.Name, meta.Pages+1, err)
		}
		meta.Pages++
		if len(page.Items) > sourcePageLimit {
			return items, fmt.Errorf("%s page %d exceeded the bounded %d-record page contract", meta.Name, meta.Pages, sourcePageLimit)
		}
		for index, item := range page.Items {
			if err := budget.take(recordWeight); err != nil {
				meta.Omitted += len(page.Items) - index
				return items, err
			}
			identifier := strings.TrimSpace(idOf(item))
			if identifier == "" {
				return items, fmt.Errorf("%s page %d contains a record without a stable ID", meta.Name, meta.Pages)
			}
			encoded, err := json.Marshal(item)
			if err != nil {
				return items, fmt.Errorf("compare %s record %s: %w", meta.Name, identifier, err)
			}
			if prior, exists := seenRecords[identifier]; exists {
				if string(prior) != string(encoded) {
					return items, fmt.Errorf("%s contains a conflicting duplicate stable ID", meta.Name)
				}
				continue
			}
			seenRecords[identifier] = encoded
			items = append(items, item)
		}
		next := strings.TrimSpace(page.NextCursor)
		if next == "" {
			if shortPageRequired && len(page.Items) == sourcePageLimit {
				meta.Complete = false
				meta.PartialReason = fmt.Sprintf("%s returned its %d-record API cap without a continuation cursor", meta.Name, sourcePageLimit)
				return items, nil
			}
			meta.Complete = true
			return items, nil
		}
		if err := validateOpaqueCursor(next); err != nil {
			return items, fmt.Errorf("%s returned malformed pagination state: %w", meta.Name, err)
		}
		if next == cursor || seenCursors[next] {
			return items, fmt.Errorf("%s returned a repeated pagination cursor", meta.Name)
		}
		seenCursors[next] = true
		cursor = next
	}
}

func pagePath(endpoint, cursor string) (string, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return "", fmt.Errorf("parse source endpoint: %w", err)
	}
	query := parsed.Query()
	query.Set("limit", fmt.Sprintf("%d", sourcePageLimit))
	if cursor != "" {
		query.Set("cursor", cursor)
	}
	parsed.RawQuery = query.Encode()
	return parsed.String(), nil
}

func validateOpaqueCursor(cursor string) error {
	if len(cursor) == 0 || len(cursor) > 4096 || strings.ContainsAny(cursor, "\r\n\t ") {
		return errors.New("cursor is empty, oversized, or contains whitespace")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil || len(decoded) == 0 {
		return errors.New("cursor is not bounded URL-safe base64")
	}
	return nil
}

func markPartial(meta *collectionMeta, reason string) {
	meta.Complete = false
	if meta.PartialReason == "" {
		meta.PartialReason = reason
	}
}
