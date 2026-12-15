// Package worker runs the background jobs: webhook delivery, overdue notices
// and PDF cache cleanup.
package worker

import (
	"context"
	"encoding/json"
	"log/slog"
	"time"

	"github.com/acornbill/ledger/internal/storage"
	"github.com/acornbill/ledger/internal/store"
	"github.com/acornbill/ledger/internal/webhook"
)

const (
	deliveryBatch = 50
	maxAttempts   = 8
	pdfCacheTTL   = 7 * 24 * time.Hour
)

// Worker runs periodic jobs until its context is cancelled.
type Worker struct {
	log    *slog.Logger
	store  *store.Store
	sender *webhook.Sender
	files  *storage.Disk
	now    func() time.Time
}

// New returns a Worker.
func New(log *slog.Logger, st *store.Store, sender *webhook.Sender, files *storage.Disk) *Worker {
	return &Worker{log: log, store: st, sender: sender, files: files, now: time.Now}
}

// Run blocks until ctx is cancelled.
func (w *Worker) Run(ctx context.Context) {
	deliver := time.NewTicker(5 * time.Second)
	defer deliver.Stop()
	overdue := time.NewTicker(15 * time.Minute)
	defer overdue.Stop()
	purge := time.NewTicker(6 * time.Hour)
	defer purge.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-deliver.C:
			w.deliverWebhooks(ctx)
		case <-overdue.C:
			w.notifyOverdue(ctx)
		case <-purge.C:
			w.purgePDFCache()
		}
	}
}

// backoff returns the delay before retry number attempt (1-based).
func backoff(attempt int) time.Duration {
	d := 30 * time.Second << min(attempt-1, 10)
	return min(d, 6*time.Hour)
}

func (w *Worker) deliverWebhooks(ctx context.Context) {
	batch, err := w.store.Webhooks.ClaimDue(ctx, w.now(), deliveryBatch)
	if err != nil {
		w.log.Error("claim webhook deliveries", "err", err)
		return
	}
	for _, d := range batch {
		w.deliverOne(ctx, d)
	}
}

// deliverOne sends a single claimed delivery and records the outcome.
func (w *Worker) deliverOne(ctx context.Context, d store.PendingDelivery) {
	err := w.sender.Send(ctx, webhook.Delivery{
		ID:      d.ID,
		URL:     d.URL,
		Secret:  d.Secret,
		Event:   d.Event,
		Payload: d.Payload,
	})
	if err == nil {
		if err := w.store.Webhooks.MarkDelivered(ctx, d.ID); err != nil {
			w.log.Error("mark delivery delivered", "delivery_id", d.ID, "err", err)
		}
		return
	}

	giveUp := d.Attempts >= maxAttempts
	w.log.Warn("webhook delivery failed", "delivery_id", d.ID, "tenant_id", d.TenantID,
		"attempt", d.Attempts, "give_up", giveUp, "err", err)
	next := w.now().Add(backoff(d.Attempts))
	if err := w.store.Webhooks.MarkFailed(ctx, d.ID, err.Error(), next, giveUp); err != nil {
		w.log.Error("mark delivery failed", "delivery_id", d.ID, "err", err)
	}
}

func (w *Worker) notifyOverdue(ctx context.Context) {
	invoices, err := w.store.Invoices.ListOverdue(ctx, w.now(), 100)
	if err != nil {
		w.log.Error("list overdue invoices", "err", err)
		return
	}
	for i := range invoices {
		inv := &invoices[i]
		payload, err := json.Marshal(map[string]any{
			"type":       "invoice.overdue",
			"created_at": w.now().UTC(),
			"invoice":    inv,
		})
		if err != nil {
			w.log.Error("encode overdue event", "invoice_id", inv.ID, "err", err)
			continue
		}
		if err := w.store.Webhooks.Enqueue(ctx, inv.TenantID, "invoice.overdue", payload); err != nil {
			w.log.Error("enqueue overdue event", "invoice_id", inv.ID, "err", err)
			continue
		}
		if err := w.store.Invoices.MarkOverdueNotified(ctx, inv.TenantID, inv.ID); err != nil {
			w.log.Error("mark overdue notified", "invoice_id", inv.ID, "err", err)
		}
	}
}

func (w *Worker) purgePDFCache() {
	n, err := w.files.PurgeOlderThan(storage.KindPDF, w.now().Add(-pdfCacheTTL))
	if err != nil {
		w.log.Error("purge pdf cache", "err", err)
		return
	}
	if n > 0 {
		w.log.Info("purged cached pdfs", "count", n)
	}
}
