package vcrypto

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
)

// Shamir secret sharing over GF(2^8) with the AES reduction polynomial
// x^8 + x^4 + x^3 + x + 1 (0x11b). Field arithmetic is written without
// lookup tables so that timing does not depend on secret bytes.
//
// Share layout: [y_0 .. y_{len(secret)-1} | x]. The x coordinate is the
// last byte and is never 0 (x = 0 is the secret itself).

var (
	ErrShamirParams       = errors.New("shamir: need 2 <= threshold <= shares <= 255")
	ErrShamirEmptySecret  = errors.New("shamir: secret must not be empty")
	ErrShamirTooFewShares = errors.New("shamir: need at least 2 shares")
	ErrShamirShareLength  = errors.New("shamir: shares have different or invalid lengths")
	ErrShamirDuplicateX   = errors.New("shamir: duplicate share")
)

// gfMul multiplies in GF(2^8) in constant time.
func gfMul(a, b byte) byte {
	var p byte
	for i := 0; i < 8; i++ {
		// mask is 0xff when the low bit of b is set, else 0x00.
		mask := -(b & 1)
		p ^= a & mask
		hi := -(a >> 7)
		a = (a << 1) ^ (0x1b & hi)
		b >>= 1
	}
	return p
}

// gfInv returns a^-1 = a^254 (a must be non-zero). Constant time.
func gfInv(a byte) byte {
	// Square-and-multiply with a fixed sequence for exponent 254.
	b := gfMul(a, a)   // a^2
	c := gfMul(a, b)   // a^3
	b = gfMul(c, c)    // a^6
	b = gfMul(b, b)    // a^12
	c = gfMul(b, c)    // a^15
	b = gfMul(b, b)    // a^24
	b = gfMul(b, b)    // a^48
	b = gfMul(b, c)    // a^63
	b = gfMul(b, b)    // a^126
	b = gfMul(a, b)    // a^127
	return gfMul(b, b) // a^254
}

func gfDiv(a, b byte) byte { return gfMul(a, gfInv(b)) }

// evalPoly evaluates coefficients (constant term first) at x using Horner.
func evalPoly(coeffs []byte, x byte) byte {
	var out byte
	for i := len(coeffs) - 1; i >= 0; i-- {
		out = gfMul(out, x) ^ coeffs[i]
	}
	return out
}

// Split divides secret into n shares, any t of which reconstruct it.
func Split(secret []byte, n, t int) ([][]byte, error) {
	if t < 2 || n < t || n > 255 {
		return nil, ErrShamirParams
	}
	if len(secret) == 0 {
		return nil, ErrShamirEmptySecret
	}
	// Distinct, non-zero x coordinates in random order.
	xs, err := randomXCoords(n)
	if err != nil {
		return nil, err
	}
	shares := make([][]byte, n)
	for i := range shares {
		shares[i] = make([]byte, len(secret)+1)
		shares[i][len(secret)] = xs[i]
	}
	coeffs := make([]byte, t)
	defer Zero(coeffs)
	for idx, s := range secret {
		coeffs[0] = s
		if _, err := rand.Read(coeffs[1:]); err != nil {
			return nil, err
		}
		for i := 0; i < n; i++ {
			shares[i][idx] = evalPoly(coeffs, xs[i])
		}
	}
	return shares, nil
}

func randomXCoords(n int) ([]byte, error) {
	// Fisher-Yates shuffle of 1..255, take the first n.
	pool := make([]byte, 255)
	for i := range pool {
		pool[i] = byte(i + 1)
	}
	rnd := make([]byte, 2)
	for i := len(pool) - 1; i > 0; i-- {
		// Rejection sampling for an unbiased index in [0, i].
		bound := uint16(i + 1)
		limit := uint16(65536 - (65536 % uint32(bound)))
		var j uint16
		for {
			if _, err := rand.Read(rnd); err != nil {
				return nil, err
			}
			v := uint16(rnd[0])<<8 | uint16(rnd[1])
			if limit == 0 || v < limit {
				j = v % bound
				break
			}
		}
		pool[i], pool[j] = pool[j], pool[i]
	}
	return pool[:n], nil
}

// Combine reconstructs the secret from shares. It cannot tell whether the
// result is correct: callers must verify it (OpenVault does so by
// decrypting the keyring, which is authenticated).
func Combine(shares [][]byte) ([]byte, error) {
	if len(shares) < 2 {
		return nil, ErrShamirTooFewShares
	}
	l := len(shares[0])
	if l < 2 {
		return nil, ErrShamirShareLength
	}
	xs := make([]byte, len(shares))
	for i, s := range shares {
		if len(s) != l {
			return nil, ErrShamirShareLength
		}
		x := s[l-1]
		if x == 0 {
			return nil, ErrShamirShareLength
		}
		for j := 0; j < i; j++ {
			if subtle.ConstantTimeByteEq(xs[j], x) == 1 {
				return nil, ErrShamirDuplicateX
			}
		}
		xs[i] = x
	}
	secret := make([]byte, l-1)
	for idx := range secret {
		var acc byte
		for i := range shares {
			// Lagrange basis at 0: prod_{j != i} x_j / (x_j - x_i); in GF(2^8) minus is xor.
			basis := byte(1)
			for j := range shares {
				if i == j {
					continue
				}
				basis = gfMul(basis, gfDiv(xs[j], xs[j]^xs[i]))
			}
			acc ^= gfMul(shares[i][idx], basis)
		}
		secret[idx] = acc
	}
	return secret, nil
}
