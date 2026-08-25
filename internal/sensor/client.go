package sensor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strings"
	"time"

	"github.com/isaiahneal/overwatch/pkg/contracts"
)

type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

func (client Client) Send(ctx context.Context, event contracts.Event) error {
	if client.Token == "" {
		return errors.New("OVERWATCH_SENSOR_TOKEN is required; tokens are never defaulted")
	}
	payload, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("encode event: %w", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(client.BaseURL, "/")+"/api/v1/events", bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("create ingestion request: %w", err)
	}
	request.Header.Set("Authorization", "Bearer "+client.Token)
	request.Header.Set("Content-Type", "application/json")
	httpClient := client.HTTP
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	response, err := httpClient.Do(request)
	if err != nil {
		return fmt.Errorf("send event: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		return fmt.Errorf("control plane returned %s: %s", response.Status, strings.TrimSpace(string(body)))
	}
	return nil
}

// SendWithRetry is bounded: one initial attempt plus maxRetries, exponential
// backoff capped at 10 seconds, and full jitter. Durable spool replay stops if it
// still fails, preserving order for the next reconnect.
func (client Client) SendWithRetry(ctx context.Context, event contracts.Event, maxRetries int) error {
	var last error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if err := client.Send(ctx, event); err == nil {
			return nil
		} else {
			last = err
		}
		if attempt == maxRetries {
			break
		}
		maximum := min(10*time.Second, time.Duration(1<<attempt)*250*time.Millisecond)
		// #nosec G404 -- retry jitter is operational scheduling, not a security token.
		delay := time.Duration(rand.Int64N(maximum.Nanoseconds() + 1))
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return last
}
