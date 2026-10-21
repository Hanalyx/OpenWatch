package ssh

import (
	"crypto/sha256"
	"encoding/binary"
	"math"
	"strings"
	"time"
)

const invocationFormat = "openwatch/sudo-invocation/v1"
const invocationWrapper = `printf 'OWEXEC-%s\n' "$1" >&2 && shift && exec /bin/sh -c "$@"`

func wireLength(n int) (uint32, error) {
	if n < 0 || n > math.MaxUint32 {
		return 0, ErrInvalidInvocation
	}
	return uint32(n), nil
}
func executionTimeout(n uint64) (time.Duration, error) {
	if n == 0 || n > math.MaxInt64 {
		return 0, ErrInvalidInvocation
	}
	d := time.Duration(n)
	if d > (time.Duration(math.MaxInt64)-DefaultReservationMargin)/time.Millisecond {
		return 0, ErrInvalidInvocation
	}
	return d * time.Millisecond, nil
}

// checkedWireSize accepts synthetic lengths so overflow tests allocate no large buffers.
func checkedWireSize(lengths, counts []uint64, allocation uint64) (uint64, error) {
	total := uint64(28) // header and four fixed integers
	add := func(n uint64) bool {
		if total > allocation || n > allocation-total {
			return false
		}
		total += n
		return true
	}
	for _, count := range counts {
		if count > math.MaxUint32 || !add(4) {
			return 0, ErrInvalidInvocation
		}
	}
	for _, n := range lengths {
		if n > math.MaxUint32 || !add(4) || !add(n) {
			return 0, ErrInvalidInvocation
		}
	}
	if total > allocation {
		return 0, ErrInvalidInvocation
	}
	return total, nil
}
func validExecutionLimits(l ExecutionLimits) bool {
	return l.TimeoutMillis > 0 && l.TimeoutMillis <= uint64((math.MaxInt64-int64(DefaultReservationMargin))/int64(time.Millisecond)) && l.StdoutBytes > 0 && l.StderrBytes > 0 && uint64(l.StdoutBytes) <= uint64(^uint(0)>>1) && uint64(l.StderrBytes) <= uint64(^uint(0)>>1)
}
func canonicalInvocation(d invocationData) ([]byte, error) {
	if !validExecutionLimits(d.limits) || d.port == 0 || d.port > 65535 {
		return nil, ErrInvalidInvocation
	}
	lengths := make([]uint64, 0, len(d.text)+len(d.flags)+len(d.args))
	for _, s := range d.text {
		if strings.ContainsRune(s, 0) {
			return nil, ErrInvalidInvocation
		}
		lengths = append(lengths, uint64(len(s)))
	}
	for _, array := range [][]string{d.flags, d.args} {
		for _, s := range array {
			if strings.ContainsRune(s, 0) {
				return nil, ErrInvalidInvocation
			}
			lengths = append(lengths, uint64(len(s)))
		}
	}
	size, err := checkedWireSize(lengths, []uint64{uint64(len(d.flags)), uint64(len(d.args))}, uint64(^uint(0)>>1))
	if err != nil {
		return nil, err
	}
	if size > math.MaxInt64 {
		return nil, ErrInvalidInvocation
	}
	out := make([]byte, 0, int(size))
	out = append(out, []byte("OWSUDO\x00\x01")...)
	put := func(s string) error {
		n, err := wireLength(len(s))
		if err != nil {
			return err
		}
		out = binary.BigEndian.AppendUint32(out, n)
		out = append(out, s...)
		return nil
	}
	for _, s := range d.text {
		if err := put(s); err != nil {
			return nil, err
		}
	}
	for _, array := range [][]string{d.flags, d.args} {
		count, err := wireLength(len(array))
		if err != nil {
			return nil, err
		}
		out = binary.BigEndian.AppendUint32(out, count)
		for _, s := range array {
			if err := put(s); err != nil {
				return nil, err
			}
		}
	}
	out = binary.BigEndian.AppendUint32(out, d.port)
	out = binary.BigEndian.AppendUint64(out, d.limits.TimeoutMillis)
	out = binary.BigEndian.AppendUint32(out, d.limits.StdoutBytes)
	out = binary.BigEndian.AppendUint32(out, d.limits.StderrBytes)
	return out, nil
}
func invocationDigest(d invocationData) [32]byte {
	b, err := canonicalInvocation(d)
	if err != nil {
		return [32]byte{}
	}
	return sha256.Sum256(b)
}
