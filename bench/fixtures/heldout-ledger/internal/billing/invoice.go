// Package billing contains the invoice domain model and its calculations.
package billing

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Status is the lifecycle state of an invoice.
type Status string

const (
	StatusDraft Status = "draft"
	StatusOpen  Status = "open"
	StatusPaid  Status = "paid"
	StatusVoid  Status = "void"
)

// Limits applied to invoice input.
const (
	MaxLines      = 200
	MaxQuantity   = 100_000
	MaxUnitAmount = 1_000_000_000 // minor units
	MaxTaxRateBP  = 5_000         // 50%
)

// ErrInvalid wraps validation failures.
var ErrInvalid = errors.New("invalid invoice")

// Line is a single invoice line. Amounts are in minor units of the invoice currency.
type Line struct {
	ID          int64  `json:"id"`
	Position    int    `json:"position"`
	Description string `json:"description"`
	Quantity    int32  `json:"quantity"`
	UnitAmount  int64  `json:"unit_amount"`
	TaxRateBP   int32  `json:"tax_rate_bp"`
}

// Amount is the line total before tax.
func (l Line) Amount() int64 { return int64(l.Quantity) * l.UnitAmount }

// Tax is the tax for the line, rounded half up to the minor unit.
func (l Line) Tax() int64 { return (l.Amount()*int64(l.TaxRateBP) + 5_000) / 10_000 }

// Invoice is a bill sent by a tenant to one of its customers.
type Invoice struct {
	ID             int64      `json:"id"`
	TenantID       int64      `json:"-"`
	CustomerID     int64      `json:"customer_id"`
	Number         string     `json:"number,omitempty"`
	Status         Status     `json:"status"`
	Currency       string     `json:"currency"`
	Notes          string     `json:"notes"`
	IssueDate      *time.Time `json:"issue_date,omitempty"`
	DueDate        *time.Time `json:"due_date,omitempty"`
	Lines          []Line     `json:"lines"`
	Subtotal       int64      `json:"subtotal"`
	Tax            int64      `json:"tax"`
	Total          int64      `json:"total"`
	AmountPaid     int64      `json:"amount_paid"`
	AmountRefunded int64      `json:"amount_refunded"`
	ShareToken     string     `json:"-"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// Recalculate recomputes subtotal, tax and total from the lines.
func (inv *Invoice) Recalculate() {
	var sub, tax int64
	for _, l := range inv.Lines {
		sub += l.Amount()
		tax += l.Tax()
	}
	inv.Subtotal, inv.Tax, inv.Total = sub, tax, sub+tax
}

// Balance is the amount still owed by the customer.
func (inv *Invoice) Balance() int64 {
	if b := inv.Total - inv.AmountPaid; b > 0 {
		return b
	}
	return 0
}

// Refundable is the amount that has been paid and not yet refunded.
func (inv *Invoice) Refundable() int64 { return inv.AmountPaid - inv.AmountRefunded }

// ValidateDraft checks a new invoice before it is stored.
func ValidateDraft(inv *Invoice) error {
	if !ValidCurrency(inv.Currency) {
		return fmt.Errorf("%w: unsupported currency %q", ErrInvalid, inv.Currency)
	}
	if len(inv.Notes) > 4_000 {
		return fmt.Errorf("%w: notes too long", ErrInvalid)
	}
	if len(inv.Lines) == 0 || len(inv.Lines) > MaxLines {
		return fmt.Errorf("%w: an invoice needs between 1 and %d lines", ErrInvalid, MaxLines)
	}
	for i, l := range inv.Lines {
		if err := ValidateLine(l); err != nil {
			return fmt.Errorf("line %d: %w", i+1, err)
		}
	}
	return nil
}

// ValidateLine checks the bounds of a single line.
func ValidateLine(l Line) error {
	switch {
	case strings.TrimSpace(l.Description) == "" || len(l.Description) > 500:
		return fmt.Errorf("%w: description must be 1-500 characters", ErrInvalid)
	case l.Quantity <= 0 || l.Quantity > MaxQuantity:
		return fmt.Errorf("%w: quantity out of range", ErrInvalid)
	case l.UnitAmount < 0 || l.UnitAmount > MaxUnitAmount:
		return fmt.Errorf("%w: unit amount out of range", ErrInvalid)
	case l.TaxRateBP < 0 || l.TaxRateBP > MaxTaxRateBP:
		return fmt.Errorf("%w: tax rate out of range", ErrInvalid)
	}
	return nil
}
