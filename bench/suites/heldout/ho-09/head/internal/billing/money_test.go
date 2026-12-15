package billing

import "testing"

func TestFormatAmountExtra(t *testing.T) {
	cases := []struct {
		amount   int64
		currency string
		want     string
	}{
		{100, "USD", "1.00 USD"},
		{-5, "EUR", "-0.05 EUR"},
		{1000000000, "USD", "10,000,000.00 USD"},
		{7, "JPY", "7 JPY"},
		{-1000000, "JPY", "-1,000,000 JPY"},
	}
	for _, c := range cases {
		if got := FormatAmount(c.amount, c.currency); got != c.want {
			t.Errorf("FormatAmount(%d, %s) = %q, want %q", c.amount, c.currency, got, c.want)
		}
	}
}

func TestValidCurrency(t *testing.T) {
	for _, c := range []string{"USD", "EUR", "JPY"} {
		if !ValidCurrency(c) {
			t.Errorf("ValidCurrency(%q) = false", c)
		}
	}
	for _, c := range []string{"usd", "BTC", "", "US"} {
		if ValidCurrency(c) {
			t.Errorf("ValidCurrency(%q) = true", c)
		}
	}
}
