package webhook

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"
)

// Delivery is one event notification for one endpoint.
type Delivery struct {
	ID      int64
	URL     string
	Secret  string
	Event   string
	Payload []byte
}

// Sender posts signed deliveries.
type Sender struct {
	client *http.Client
	now    func() time.Time
}

// NewSender returns a Sender that uses client, which should come from NewSafeClient.
func NewSender(client *http.Client) *Sender {
	return &Sender{client: client, now: time.Now}
}

// Send posts d and returns an error unless the endpoint answered with a 2xx status.
func (s *Sender) Send(ctx context.Context, d Delivery) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.URL, bytes.NewReader(d.Payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "AcornBill-Webhooks/1.0")
	req.Header.Set("X-Ledger-Event", d.Event)
	req.Header.Set("X-Ledger-Delivery", strconv.FormatInt(d.ID, 10))
	req.Header.Set(SignatureHeader, Sign(d.Secret, s.now(), d.Payload))

	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("endpoint responded %s", resp.Status)
	}
	return nil
}
