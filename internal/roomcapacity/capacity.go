// Package roomcapacity computes the room budget from one filesystem snapshot.
// A budget is an admission estimate, not a reservation against other writers.
package roomcapacity

import (
	"errors"
	"math"
)

const MaxRooms = 100000

// Input values are bytes allocated or available on the workspace filesystem.
// Reservations conservatively include the full estimated size of each in-flight
// checkout, even when some bytes have already appeared in Available.
type Input struct {
	Total, Available, Checkout, Pooled, Reservations uint64
	Rooms                                            int
	ReservePercent                                   uint8
	RoomOverride                                     int
	PoolOverride                                     uint64
}

type Budget struct {
	Total, Available, Reserve, Checkout, Pooled, Reservations, Headroom uint64
	Rooms, RoomCap                                                      int
	PoolCap                                                             uint64
}

// Compute keeps the free-pool ceiling and room count tied to the same free
// space. Existing pool allocation is already reflected in Available and is
// added only to the absolute pool ceiling, never to incremental headroom.
func Compute(in Input) (Budget, error) {
	if in.Total == 0 || in.Available > in.Total || in.Checkout == 0 || in.ReservePercent > 100 || in.Rooms < 0 || in.Rooms > MaxRooms || in.RoomOverride < 0 || in.RoomOverride > MaxRooms {
		return Budget{}, errors.New("invalid room capacity input")
	}
	reserve := (in.Total/100)*uint64(in.ReservePercent) + ((in.Total%100)*uint64(in.ReservePercent)+99)/100
	headroom := uint64(0)
	if in.Available > reserve {
		headroom = in.Available - reserve
		if in.Reservations >= headroom {
			headroom = 0
		} else {
			headroom -= in.Reservations
		}
	}
	cap := MaxRooms
	if slots := headroom / in.Checkout; slots < uint64(MaxRooms-in.Rooms) {
		cap = in.Rooms + int(slots)
	}
	if in.RoomOverride != 0 && in.RoomOverride < cap {
		cap = in.RoomOverride
	}
	poolCap := uint64(math.MaxInt64)
	if in.Pooled < poolCap && headroom < poolCap-in.Pooled {
		poolCap = in.Pooled + headroom
	}
	if in.PoolOverride != 0 && in.PoolOverride < poolCap {
		poolCap = in.PoolOverride
	}
	return Budget{in.Total, in.Available, reserve, in.Checkout, in.Pooled, in.Reservations, headroom, in.Rooms, cap, poolCap}, nil
}
