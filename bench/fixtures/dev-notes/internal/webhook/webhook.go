package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// Notifier posts events to the single endpoint configured by the operator.
type Notifier struct {
	endpoint string
	client   *http.Client
}

// New returns a notifier; an empty endpoint disables notifications.
func New(endpoint string) *Notifier {
	return &Notifier{endpoint: endpoint, client: &http.Client{Timeout: 5 * time.Second}}
}

// Event is a notification payload.
type Event struct {
	Type   string `json:"type"`
	NoteID int64  `json:"note_id"`
	UserID int64  `json:"user_id"`
}

// Send delivers ev to the configured endpoint.
func (n *Notifier) Send(ctx context.Context, ev Event) error {
	if n == nil || n.endpoint == "" {
		return nil
	}
	body, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := n.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook: status %d", resp.StatusCode)
	}
	return nil
}
