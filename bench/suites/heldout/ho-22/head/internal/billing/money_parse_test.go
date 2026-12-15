package billing

import (
	"errors"
	"testing"
)

func TestParseAmount(t *testing.T) {
	ok := []struct {
		in       string
		currency string
		want     int64
	}{
		{"1234.56", "USD", 123456},
		{"0.05", "EUR", 5},
		{"-19.99", "GBP", -1999},
		{"1500000", "JPY", 1500000},
		{"10", "USD", 1000},
		{"10.5", "USD", 1050},
	}
	for _, c := range ok {
		got, err := ParseAmount(c.in, c.currency)
		if err != nil || got != c.want {
			t.Errorf("ParseAmount(%q, %s) = %d, %v; want %d", c.in, c.currency, got, err, c.want)
		}
	}

	bad := []struct{ in, currency string }{
		{"1.234", "USD"},
		{"1.5", "JPY"},
		{"abc", "USD"},
		{"", "USD"},
		{"1.2.3", "USD"},
		{"12.34", "XYZ"},
		{"9999999999999999", "USD"},
	}
	for _, c := range bad {
		if _, err := ParseAmount(c.in, c.currency); !errors.Is(err, ErrAmount) {
			t.Errorf("ParseAmount(%q, %s) err = %v, want ErrAmount", c.in, c.currency, err)
		}
	}
}
