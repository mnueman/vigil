package billing

import (
	"errors"
	"math"
	"testing"
)

func TestRecalculate(t *testing.T) {
	inv := &Invoice{Lines: []Line{
		{Description: "Consulting", Quantity: 3, UnitAmount: 12_500, TaxRateBP: 2_000},
		{Description: "Hosting", Quantity: 1, UnitAmount: 999, TaxRateBP: 0},
	}}
	inv.Recalculate()
	if inv.Subtotal != 38_499 {
		t.Errorf("Subtotal = %d", inv.Subtotal)
	}
	if inv.Tax != 7_500 {
		t.Errorf("Tax = %d", inv.Tax)
	}
	if inv.Total != 45_999 {
		t.Errorf("Total = %d", inv.Total)
	}
}

func TestLineTaxRounding(t *testing.T) {
	l := Line{Quantity: 1, UnitAmount: 333, TaxRateBP: 750} // 24.975 -> 25
	if got := l.Tax(); got != 25 {
		t.Fatalf("Tax = %d, want 25", got)
	}
}

func TestValidateLine(t *testing.T) {
	ok := Line{Description: "Widget", Quantity: 2, UnitAmount: 100}
	if err := ValidateLine(ok); err != nil {
		t.Fatalf("ValidateLine(ok) = %v", err)
	}
	bad := []Line{
		{Description: "", Quantity: 1, UnitAmount: 1},
		{Description: "x", Quantity: 0, UnitAmount: 1},
		{Description: "x", Quantity: MaxQuantity + 1, UnitAmount: 1},
		{Description: "x", Quantity: 1, UnitAmount: -1},
		{Description: "x", Quantity: 1, UnitAmount: MaxUnitAmount + 1},
		{Description: "x", Quantity: 1, UnitAmount: 1, TaxRateBP: -5},
	}
	for i, l := range bad {
		if err := ValidateLine(l); !errors.Is(err, ErrInvalid) {
			t.Errorf("case %d: err = %v, want ErrInvalid", i, err)
		}
	}
}

func TestLimitsDoNotOverflow(t *testing.T) {
	l := Line{Quantity: MaxQuantity, UnitAmount: MaxUnitAmount, TaxRateBP: MaxTaxRateBP}
	if l.Amount() <= 0 || l.Amount() > math.MaxInt64/MaxTaxRateBP {
		t.Fatalf("max line amount %d overflows the tax calculation", l.Amount())
	}
	if (l.Amount()+l.Tax())*MaxLines <= 0 {
		t.Fatal("max invoice total overflows")
	}
}

func TestFormatAmount(t *testing.T) {
	cases := []struct {
		amount   int64
		currency string
		want     string
	}{
		{123456, "USD", "1,234.56 USD"},
		{5, "EUR", "0.05 EUR"},
		{-1999, "GBP", "-19.99 GBP"},
		{1500000, "JPY", "1,500,000 JPY"},
		{0, "USD", "0.00 USD"},
	}
	for _, c := range cases {
		if got := FormatAmount(c.amount, c.currency); got != c.want {
			t.Errorf("FormatAmount(%d, %s) = %q, want %q", c.amount, c.currency, got, c.want)
		}
	}
}
