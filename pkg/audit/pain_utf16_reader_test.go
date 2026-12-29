package audit

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

type scriptedChunkReader struct {
	chunks [][]byte
	idx    int
}

func (r *scriptedChunkReader) Read(p []byte) (int, error) {
	if r.idx >= len(r.chunks) {
		return 0, io.EOF
	}
	c := r.chunks[r.idx]
	r.idx++
	return copy(p, c), nil
}

func TestPainUTF16ReaderContract(t *testing.T) {
	// Split a surrogate pair (U+1F600 = D83D DE00 in UTF-16LE) across two separate reads.
	var hi, lo [2]byte
	binary.LittleEndian.PutUint16(hi[:], 0xD83D)
	binary.LittleEndian.PutUint16(lo[:], 0xDE00)
	r := &painUTF16Reader{
		src:    &scriptedChunkReader{chunks: [][]byte{hi[:], lo[:]}},
		little: true,
	}
	var dst [16]byte
	n, err := r.Read(dst[:])
	if err != nil {
		t.Fatalf("Read across split surrogate returned err=%v, want nil", err)
	}
	if n == 0 || string(dst[:n]) != "😀" {
		t.Fatalf("Read = (%d, %q), want (4, \"😀\")", n, string(dst[:n]))
	}
	if n, err = r.Read(dst[:]); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("expected (0, io.EOF), got (%d, %v)", n, err)
	}

	// Odd trailing byte at EOF must return io.ErrUnexpectedEOF.
	rOdd := &painUTF16Reader{
		src:    bytes.NewReader([]byte{'A', 0x00, 0x42}),
		little: true,
	}
	out, err := io.ReadAll(rOdd)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected io.ErrUnexpectedEOF for odd trailing byte, got out=%q err=%v", string(out), err)
	}
	if string(out) != "A" {
		t.Fatalf("expected decoded prefix \"A\", got %q", string(out))
	}

	// Misbehaving underlying reader returning (0, nil) must return io.ErrNoProgress.
	rStall := &painUTF16Reader{
		src:    &scriptedChunkReader{chunks: [][]byte{{}}},
		little: true,
	}
	if _, err := rStall.Read(dst[:]); !errors.Is(err, io.ErrNoProgress) {
		t.Fatalf("expected io.ErrNoProgress on stalled reader, got %v", err)
	}
}
