package mpcauction

import (
	"crypto/sha256"
	"math"

	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// Bidder is recognised as a_l by the seller
type Bidder struct {
	Id uint

	PostionInRing int // position in the ring (0..numBidders-1)

	// Private codes
	// a_{l,i,j} for all i,j ; e_{l,j} ; c_{l,i}  (all mod N)
	a [][]*secp.ModNScalar
	e []*secp.ModNScalar
	c []*secp.ModNScalar

	// Results of Algorithm 1 per j:
	Kul [][]secp.JacobianPoint // Ku,l,j (u rows, j cols)
	Ful [][]secp.JacobianPoint // Fu,l,j
	Cul [][]secp.JacobianPoint // Cu,l,j

	Kl []secp.JacobianPoint // ∑_u Ku,l,j   (EC-add == product in multiplicative group)
	Cl []secp.JacobianPoint // ∑_v Cu,l,j
	Fl []secp.JacobianPoint // ∑_u Fu,l,j

	// Bid and commitment Pl
	Bid        int
	numBidders int
	bidLen     int // in bits
	Pl         secp.JacobianPoint

	BiddersIds []uint // List of all bidders' Ids

	ringChannel RingChannel
}

func (b *Bidder) initCodes() error {
	for i := 0; i < b.numBidders; i++ {
		for j := 0; j < b.bidLen; j++ {
			random_scalar, err := modNRandom()
			if err != nil {
				return err
			}
			b.a[i][j] = &random_scalar
		}

		for j := 0; j < b.bidLen; j++ {
			random_scalar, err := modNRandom()
			if err != nil {
				return err
			}
			b.e[j] = &random_scalar
		}

		for i := 0; i < b.numBidders; i++ {
			random_scalar, err := modNRandom()
			if err != nil {
				return err
			}
			b.c[i] = &random_scalar
		}
	}
	return nil
}

func (b *Bidder) getNexNeighbourId() uint {
	nextId := uint(math.MaxUint32) // wrap around
	for _, id := range b.BiddersIds {
		if b.Id < id && id < nextId {
			nextId = id
		}
	}

	return nextId
}

func (b *Bidder) getPrevNeighbourId() uint {
	prevId := uint(0) // wrap around
	for _, id := range b.BiddersIds {
		if id < b.Id && id > prevId {
			prevId = id
		}
	}
	return prevId
}

func (b *Bidder) indexToBidderId(index uint) uint {

	sortedIds := make([]uint, len(b.BiddersIds))
	copy(sortedIds, b.BiddersIds)
	// Simple bubble sort for small number of bidders
	for i := 0; i < len(sortedIds)-1; i++ {
		for j := 0; j < len(sortedIds)-i-1; j++ {
			if sortedIds[j] > sortedIds[j+1] {
				sortedIds[j], sortedIds[j+1] = sortedIds[j+1], sortedIds[j]
			}
		}
	}

	return sortedIds[index]
}

func (b *Bidder) InitatiateKeyGen() {
	go b.processForwardKeyGen()
	go b.processBackwardKeyGen()
	go b.processDirectCheckKeys()
	go b.processDirectFakeKeys()

	twoNminus3 := intoScalar(uint32(2*b.bidLen - 3))

	for j := 0; j < b.bidLen; j++ {
		for i := 0; i < b.numBidders; i++ {
			sumOthers := modNZero()

			for u := 0; u < b.numBidders; u++ {
				if u == i {
					continue
				}

				sumOthers.Add(b.a[u][j])
			}

			inversSum := modNZero()
			inversSum.NegateVal(&sumOthers)

			// K
			KC := modNZero()
			KC.Set(b.a[i][j])
			KC.Add(&sumOthers).Mul(b.e[j])

			// C
			CC := modNZero()
			CC.Set(b.a[i][j])
			CC.Add(&sumOthers).Mul(b.e[j]).Mul(b.e[j])

			// F
			FC := modNZero()
			FC.Set(b.a[i][j])
			FC.Mul(&twoNminus3).Add(&inversSum).Mul(b.e[j]).Mul(b.e[j])

			b.Kul[i][j] = elemBaseMul(&KC)
			b.Cul[i][j] = elemBaseMul(&CC)
			b.Ful[i][j] = elemBaseMul(&FC)

		}

	}
}

func (b *Bidder) processForwardKeyGen() error {
	var err error

	for message := range b.ringChannel.RecvFromNext() {

		if message.Counter == b.numBidders-1 {
			for i := 0; i < b.numBidders; i++ {
				playerId := b.indexToBidderId(uint(i))
				if playerId == b.Id {
					b.Kl, err = vectorAdd(b.Kl, message.K[i])
					if err != nil {
						return err
					}

					hashList := make([][]byte, len(b.Kl))
					for _, l := range message.K[i] {
						ele, err := elemSerializeCompressed(l)
						if err != nil {
							return err
						}
						h := sha256.Sum256(ele) //Compute the hash of K_,u_,l_,j
						hashList = append(hashList, h[:])
					}

					b.ringChannel.SendHashToSeller(hashList)
					continue
				}
				// send DirectFowardMessage to playerId
				K_i := message.K[i]
				F_i := message.F[i]

				b.ringChannel.SendDirectCheckKeys(playerId, DirectCheckKeysMessage{
					K: K_i,
					F: F_i,
				})
			}

			return nil
		} else {
			new_message := CheckKeysMessage{
				Counter: message.Counter + 1,
				K:       make([][]secp.JacobianPoint, b.numBidders),
				F:       make([][]secp.JacobianPoint, b.numBidders),
			}

			for i := 0; i < b.numBidders; i++ {
				new_message.K[i] = make([]secp.JacobianPoint, b.bidLen)
				new_message.F[i] = make([]secp.JacobianPoint, b.bidLen)
				for j := 0; j < b.bidLen; j++ {
					// K
					new_message.K[i][j] = elemMul(message.K[i][j], b.e[j])
					// F
					new_message.F[i][j] = elemMul(message.F[i][j], b.e[j])
				}
			}

			err := b.ringChannel.SendToNext(b.getNexNeighbourId(), new_message)

			if err != nil {
				return err
			}
		}
	}

	return nil
}

func (b *Bidder) processBackwardKeyGen() error {
	var err error

	for message := range b.ringChannel.RecvFromPrev() {

		if message.Counter == b.numBidders-1 {
			for i := 0; i < b.numBidders; i++ {
				playerId := b.indexToBidderId(uint(i))
				if playerId == b.Id {
					b.Cl, err = vectorAdd(b.Cl, message.C[i])
					if err != nil {
						return err
					}
					continue
				}
				C_i := message.C[i]
				b.ringChannel.SendDirectFakeKeys(playerId, DirectFakeKeysMessage{
					C: C_i,
				})
			}

			return nil
		} else {
			new_message := FakeKeysMessage{
				Counter: message.Counter + 1,
				C:       make([][]secp.JacobianPoint, b.numBidders),
			}

			for i := 0; i < b.numBidders; i++ {
				new_message.C[i] = make([]secp.JacobianPoint, b.bidLen)
				for j := 0; j < b.bidLen; j++ {
					// C
					new_message.C[i][j] = elemMul(message.C[i][j], b.e[j])
				}
			}

			err := b.ringChannel.SendToPrev(b.getNexNeighbourId(), new_message)

			if err != nil {
				return err
			}
		}
	}

	return nil

}

func (b *Bidder) processDirectCheckKeys() error {
	counter := 0

	for message := range b.ringChannel.RecvDirectCheckKeys() {
		b.Kl, _ = vectorAdd(b.Kl, message.K)
		b.Fl, _ = vectorAdd(b.Fl, message.F)
		counter++

		if counter == b.numBidders-1 {
			break
		}
	}

	return nil
}

func (b *Bidder) processDirectFakeKeys() error {
	counter := 0

	for message := range b.ringChannel.RecvDirectFakeKeys() {
		b.Cl, _ = vectorAdd(b.Cl, message.C)
		counter++

		if counter == b.numBidders-1 {
			break
		}
	}

	return nil
}
