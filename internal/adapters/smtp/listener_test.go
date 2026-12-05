package smtp

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"testing"
)

func TestTransientAcceptError(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		err  error
		want bool
	}{
		"out of descriptors": {&net.OpError{Op: "accept", Err: os.NewSyscallError("accept", syscall.EMFILE)}, true},
		"system table full":  {fmt.Errorf("accept: %w", syscall.ENFILE), true},
		"aborted connection": {syscall.ECONNABORTED, true},
		"timeout":            {&net.DNSError{IsTimeout: true}, true},
		"closed listener":    {net.ErrClosed, false},
		"unrelated":          {errors.New("boom"), false},
	} {
		if got := transientAcceptError(tc.err); got != tc.want {
			t.Errorf("%s: transientAcceptError = %v, want %v", name, got, tc.want)
		}
	}
}
