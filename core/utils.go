package mpcauction

import (
	"crypto/rand"

	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

func modNZero() secp.ModNScalar {
	var z secp.ModNScalar
	// zero value is 0
	return z
}

func modNRandom() (secp.ModNScalar, error) {
	for {
		var b [32]byte
		if _, err := rand.Read(b[:]); err != nil {
			return modNZero(), err
		}
		var s secp.ModNScalar
		_ = s.SetByteSlice(b[:])
		if !s.IsZero() {
			return s, nil
		}
	}
}

func intoScalar(x uint32) secp.ModNScalar {
	var s secp.ModNScalar
	s.SetInt(x)
	return s
}

func elemBaseMul(k *secp.ModNScalar) secp.JacobianPoint {
	// Adjust name if your local API differs (e.g., ScalarBaseMultNonConst)
	var r secp.JacobianPoint
	secp.ScalarBaseMultNonConst(k, &r)
	return r
}

// P * k
func elemMul(a secp.JacobianPoint, k *secp.ModNScalar) secp.JacobianPoint {
	// Adjust name if your local API differs (e.g., ScalarMultNonConst)
	var r secp.JacobianPoint
	secp.ScalarMultNonConst(k, &a, &r)
	return r
}

func vectorAdd(a, b []secp.JacobianPoint) ([]secp.JacobianPoint, error) {
	if len(a) != len(b) {
		return nil, ErrMismatchedLengths
	}
	r := make([]secp.JacobianPoint, len(a))
	for i := 0; i < len(a); i++ {
		secp.AddNonConst(&a[i], &b[i], &r[i])
	}
	return r, nil

}

func elemSerializeCompressed(e secp.JacobianPoint) ([]byte, error) {
	var ax, ay secp.FieldVal
	ax.Set(&e.X)
	ay.Set(&e.Y)

	// Convert to affine if needed
	aff := e
	aff.ToAffine()

	// Build a PublicKey from affine X,Y (FieldVal → big.Int)
	x := aff.X
	y := aff.Y
	pk := secp.NewPublicKey(&x, &y)
	return pk.SerializeCompressed(), nil
}
