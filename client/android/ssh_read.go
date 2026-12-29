package android

import (
	"io"
	"time"
)

const (
	sshReadSize  = 4096
	sshBatchSize = 32 * 1024
	sshCoalesce  = 2 * time.Millisecond
)

// readCoalesced reads r and passes bytes to emit. Reads that arrive within
// coalesce are combined into one emit so an open session does not cross into
// Java on every read. The slice passed to emit stays valid after emit returns.
// The read error, including EOF, is returned unchanged for the caller to map
// onto the closed-session path.
func readCoalesced(r io.Reader, coalesce time.Duration, maxBatch int, emit func([]byte)) error {
	if coalesce <= 0 {
		coalesce = sshCoalesce
	}
	if maxBatch < sshReadSize {
		maxBatch = sshReadSize
	}

	type piece struct {
		data []byte
		err  error
	}
	in := make(chan piece, 8)
	go func() {
		buf := make([]byte, sshReadSize)
		for {
			n, err := r.Read(buf)
			var data []byte
			if n > 0 {
				data = make([]byte, n)
				copy(data, buf[:n])
			}
			in <- piece{data: data, err: err}
			if err != nil {
				return
			}
		}
	}()

	timer := time.NewTimer(coalesce)
	if !timer.Stop() {
		<-timer.C
	}
	defer timer.Stop()

	armed := false
	var batch []byte
	flush := func() {
		if len(batch) == 0 {
			return
		}
		out := batch
		batch = nil
		emit(out)
	}
	disarm := func() {
		if !armed {
			return
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		armed = false
	}

	for {
		select {
		case p := <-in:
			if len(p.data) > 0 {
				batch = append(batch, p.data...)
				if len(batch) >= maxBatch {
					disarm()
					flush()
				} else if !armed {
					timer.Reset(coalesce)
					armed = true
				}
			}
			if p.err != nil {
				disarm()
				flush()
				return p.err
			}
		case <-timer.C:
			armed = false
			flush()
		}
	}
}
