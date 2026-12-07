package gate

import (
	"context"
	"io"
	"sync"
)

type writeCloser interface {
	CloseWrite() error
}

func closeWrite(w io.Writer) {
	if wc, ok := w.(writeCloser); ok {
		_ = wc.CloseWrite()
	}
}

// Relay copies bytes bidirectionally between a and b, propagating half-close (EOF)
// in each direction and closing both endpoints on ctx cancellation or completion.
func Relay(ctx context.Context, a, b io.ReadWriteCloser) error {
	done := make(chan struct{})
	defer close(done)

	go func() {
		select {
		case <-ctx.Done():
			_ = a.Close()
			_ = b.Close()
		case <-done:
		}
	}()

	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)

	copyOne := func(dst, src io.ReadWriteCloser) {
		defer wg.Done()
		_, err := io.Copy(dst, src)
		closeWrite(dst)
		errCh <- err
	}

	go copyOne(b, a)
	go copyOne(a, b)

	wg.Wait()
	_ = a.Close()
	_ = b.Close()

	err1 := <-errCh
	err2 := <-errCh
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err1 != nil {
		return err1
	}
	return err2
}
