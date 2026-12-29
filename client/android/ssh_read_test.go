package android

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"time"
)

type scriptReader struct {
	chunks [][]byte
	gap    time.Duration
	i      int
}

func (s *scriptReader) Read(p []byte) (int, error) {
	if s.i > 0 && s.gap > 0 {
		time.Sleep(s.gap)
	}
	if s.i >= len(s.chunks) {
		return 0, io.EOF
	}
	n := copy(p, s.chunks[s.i])
	s.i++
	return n, nil
}

func TestReadCoalescedBatchesABurst(t *testing.T) {
	r := &scriptReader{chunks: [][]byte{[]byte("one"), []byte("two"), []byte("three")}}
	var emits [][]byte
	err := readCoalesced(r, 30*time.Millisecond, 32*1024, func(b []byte) {
		emits = append(emits, append([]byte(nil), b...))
	})
	if !errors.Is(err, io.EOF) {
		t.Fatalf("err = %v", err)
	}
	if len(emits) != 1 {
		t.Fatalf("emits = %d, want 1 batch, payloads %q", len(emits), emits)
	}
	if !bytes.Equal(emits[0], []byte("onetwothree")) {
		t.Fatalf("batch = %q", emits[0])
	}
}

func TestReadCoalescedKeepsAQuietGapSeparate(t *testing.T) {
	r := &scriptReader{
		chunks: [][]byte{[]byte("a"), []byte("b")},
		gap:    40 * time.Millisecond,
	}
	var emits [][]byte
	err := readCoalesced(r, 15*time.Millisecond, 32*1024, func(b []byte) {
		emits = append(emits, append([]byte(nil), b...))
	})
	if !errors.Is(err, io.EOF) {
		t.Fatalf("err = %v", err)
	}
	if len(emits) != 2 {
		t.Fatalf("emits = %d (%q), want one emit per quiet read", len(emits), emits)
	}
}
