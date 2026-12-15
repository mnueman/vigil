package billing

import (
	"strconv"
	"strings"
)

// currencyExponent lists supported ISO 4217 currencies and their minor-unit exponent.
var currencyExponent = map[string]int{
	"AUD": 2, "CAD": 2, "CHF": 2, "EUR": 2, "GBP": 2,
	"JPY": 0, "NZD": 2, "SEK": 2, "USD": 2,
}

// ValidCurrency reports whether code is a supported currency.
func ValidCurrency(code string) bool {
	_, ok := currencyExponent[code]
	return ok
}

// FormatAmount renders an amount in minor units, e.g. FormatAmount(123456, "USD") is "1,234.56 USD".
func FormatAmount(amount int64, currency string) string {
	exp := currencyExponent[currency]
	neg := amount < 0
	u := uint64(amount)
	if neg {
		u = -u
	}
	digits := strconv.FormatUint(u, 10)
	if len(digits) <= exp {
		digits = strings.Repeat("0", exp-len(digits)+1) + digits
	}
	whole, frac := digits[:len(digits)-exp], digits[len(digits)-exp:]

	var b strings.Builder
	if neg {
		b.WriteByte('-')
	}
	for i, r := range whole {
		if i > 0 && (len(whole)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(r)
	}
	if exp > 0 {
		b.WriteByte('.')
		b.WriteString(frac)
	}
	b.WriteByte(' ')
	b.WriteString(currency)
	return b.String()
}
