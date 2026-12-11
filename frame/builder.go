package frame

import (
	"sync"
	"sync/atomic"
)

// Builder builds and parses frames.
// It holds internal pools of frames and slices for efficiency.
type Builder struct {
	fiveHBytePool      sync.Pool
	fifteenHBytePool   sync.Pool
	fiveKBytePool      sync.Pool
	nineKBytePool      sync.Pool
	sixtyFiveKBytePool sync.Pool
	maxFrameBytePool   sync.Pool

	framePool sync.Pool

	// Margins
	offset   atomic.Int32
	overhead atomic.Int32
}

const (
	fiveHByteSize    = 500 + 100
	fifteenHByteSize = 1500 + 100
	fiveKByteSize    = 5000 + 100
	nineKByteSize    = 9500 + 100
	// sixtyFiveKByteSize holds a sealed frame with the largest message and
	// switch block, the largest frame that a router forwards, with the
	// largest margins.
	sixtyFiveKByteSize = MaxForwardedFrameSize + 2*maxFrameMargin
	// maxFrameByteSize holds the largest frame, with the largest margins.
	maxFrameByteSize = MaxFrameSize + 2*maxFrameMargin
)

// maxFrameMargin is the largest margin, before or after a frame, that
// SetFrameMargins sets.
const maxFrameMargin = 100

// MaxPooledSliceSize is the size of the largest pooled slices: GetPooledSlice
// returns nil for a larger size.
const MaxPooledSliceSize = maxFrameByteSize

// NewFrameBuilder returns a new frame builder.
func NewFrameBuilder() *Builder {
	b := &Builder{
		fiveHBytePool: sync.Pool{
			New: func() any { return make([]byte, fiveHByteSize) },
		},
		fifteenHBytePool: sync.Pool{
			New: func() any { return make([]byte, fifteenHByteSize) },
		},
		fiveKBytePool: sync.Pool{
			New: func() any { return make([]byte, fiveKByteSize) },
		},
		nineKBytePool: sync.Pool{
			New: func() any { return make([]byte, nineKByteSize) },
		},
		sixtyFiveKBytePool: sync.Pool{
			New: func() any { return make([]byte, sixtyFiveKByteSize) },
		},
		maxFrameBytePool: sync.Pool{
			New: func() any { return make([]byte, maxFrameByteSize) },
		},
	}
	// Set pools with self-reference.
	b.framePool = sync.Pool{
		New: func() any { return &FrameV2{builder: b} },
	}
	return b
}

// GetPooledSlice returns a slice from the pool (or creates one) that has
// at least the specified size.
func (b *Builder) GetPooledSlice(minSize int) (pooledSlice []byte) {
	switch {
	case minSize <= fiveHByteSize:
		return b.fiveHBytePool.Get().([]byte) //nolint:forcetypeassert
	case minSize <= fifteenHByteSize:
		return b.fifteenHBytePool.Get().([]byte) //nolint:forcetypeassert
	case minSize <= fiveKByteSize:
		return b.fiveKBytePool.Get().([]byte) //nolint:forcetypeassert
	case minSize <= nineKByteSize:
		return b.nineKBytePool.Get().([]byte) //nolint:forcetypeassert
	case minSize <= sixtyFiveKByteSize:
		return b.sixtyFiveKBytePool.Get().([]byte) //nolint:forcetypeassert
	case minSize <= maxFrameByteSize:
		return b.maxFrameBytePool.Get().([]byte) //nolint:forcetypeassert
	default:
		// Required min size cannot be satisfied.
		return nil
	}
}

// ReturnPooledSlice returns the give pooled slice to the pool.
// The provided slice must not be used anymore in any way.
func (b *Builder) ReturnPooledSlice(pooledSlice []byte) {
	//nolint:forcetypeassert

	// Revert slice back to original size.
	pooledSlice = pooledSlice[0:cap(pooledSlice)]
	// Reset slice to zero.
	clear(pooledSlice)
	// Put slice back into correct pool.
	switch len(pooledSlice) {
	case fiveHByteSize:
		b.fiveHBytePool.Put(pooledSlice) //nolint:staticcheck
	case fifteenHByteSize:
		b.fifteenHBytePool.Put(pooledSlice) //nolint:staticcheck
	case fiveKByteSize:
		b.fiveKBytePool.Put(pooledSlice) //nolint:staticcheck
	case nineKByteSize:
		b.nineKBytePool.Put(pooledSlice) //nolint:staticcheck
	case sixtyFiveKByteSize:
		b.sixtyFiveKBytePool.Put(pooledSlice) //nolint:staticcheck
	case maxFrameByteSize:
		b.maxFrameBytePool.Put(pooledSlice) //nolint:staticcheck
	default:
		// Provided slice does not match any pools.
	}
}

// FrameMargins returns the currently required margins for frames.
func (b *Builder) FrameMargins() (offset, overhead int) {
	return int(b.offset.Load()), int(b.overhead.Load())
}

// SetFrameMargins sets new required margins for new frames.
// Values must be between 0 and maxFrameMargin (inclusive).
func (b *Builder) SetFrameMargins(offset, overhead int) {
	if offset >= 0 && offset <= maxFrameMargin {
		b.offset.Store(int32(offset))
	}
	if overhead >= 0 && overhead <= maxFrameMargin {
		b.overhead.Store(int32(overhead))
	}
}
