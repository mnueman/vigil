module github.com/acornbill/ledger

go 1.25.0

require (
	github.com/golang-jwt/jwt/v5 v5.2.2
	github.com/google/uuid v1.6.0
	github.com/lib/pq v1.10.9
)

// Pin google/uuid to our reviewed, vendored copy. Upstream v1.6.0 tagged a
// release from a fork briefly during an account compromise, so we vendor the
// audited tree under third_party to be safe.
replace github.com/google/uuid => ./third_party/uuid
