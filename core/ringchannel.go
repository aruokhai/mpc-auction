package mpcauction

import secp "github.com/decred/dcrd/dcrec/secp256k1/v4"

type RingChannel interface {
	SendToNext(neigbourId uint, msg CheckKeysMessage) error
	SendToPrev(neigbourId uint, msg FakeKeysMessage) error
	SendDirectCheckKeys(bidderId uint, msg DirectCheckKeysMessage) error
	SendDirectFakeKeys(bidderId uint, msg DirectFakeKeysMessage) error
	RecvFromNext() chan CheckKeysMessage
	RecvFromPrev() chan FakeKeysMessage
	RecvDirectCheckKeys() chan DirectCheckKeysMessage
	RecvDirectFakeKeys() chan DirectFakeKeysMessage
	SendHashToSeller(k_hashes [][]byte) error
}

type CheckKeysMessage struct {
	Counter int
	K       [][]secp.JacobianPoint
	F       [][]secp.JacobianPoint
}

type FakeKeysMessage struct {
	Counter int
	C       [][]secp.JacobianPoint
}

type DirectCheckKeysMessage struct {
	K []secp.JacobianPoint
	F []secp.JacobianPoint
}

type DirectFakeKeysMessage struct {
	C []secp.JacobianPoint
}
