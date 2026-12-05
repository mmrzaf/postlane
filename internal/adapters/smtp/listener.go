package smtp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"syscall"
	"time"
)

// transientAcceptError reports failures that clear by themselves: running out
// of file descriptors or buffers, an aborted connection, or a timeout. Anything
// else means the listener is broken and the server should stop.
func transientAcceptError(err error) bool {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	for _, errno := range []syscall.Errno{syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS, syscall.ENOMEM, syscall.ECONNABORTED} {
		if errors.Is(err, errno) {
			return true
		}
	}
	return false
}

type connectionHandler func(context.Context, net.Conn)

func serveConnections(ctx context.Context, listener net.Listener, maxConnections int, logger *slog.Logger, overloadReply string, handle connectionHandler) error {
	if listener == nil {
		return errors.New("SMTP listener is required")
	}
	if maxConnections <= 0 || logger == nil || handle == nil {
		return errors.New("SMTP listener dependencies are invalid")
	}

	var wg sync.WaitGroup
	var active sync.Map
	semaphore := make(chan struct{}, maxConnections)
	shutdownDone := make(chan struct{})

	go func() {
		select {
		case <-ctx.Done():
			_ = listener.Close()
			active.Range(func(key, _ any) bool {
				_ = key.(net.Conn).Close()
				return true
			})
		case <-shutdownDone:
		}
	}()
	defer close(shutdownDone)

	var tempDelay time.Duration
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				wg.Wait()
				return nil
			}
			if transientAcceptError(err) {
				if tempDelay == 0 {
					tempDelay = 5 * time.Millisecond
				} else {
					tempDelay *= 2
				}
				if tempDelay > time.Second {
					tempDelay = time.Second
				}
				logger.Warn("temporary SMTP accept error", "error", err, "retry_in", tempDelay)
				select {
				case <-time.After(tempDelay):
					continue
				case <-ctx.Done():
					wg.Wait()
					return nil
				}
			}
			wg.Wait()
			return fmt.Errorf("accept SMTP connection: %w", err)
		}
		tempDelay = 0

		select {
		case semaphore <- struct{}{}:
			active.Store(conn, struct{}{})
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-semaphore }()
				defer active.Delete(conn)
				defer conn.Close()
				defer func() {
					if recovered := recover(); recovered != nil {
						logger.Error("panic in SMTP session", "panic", recovered, "remote", conn.RemoteAddr().String())
					}
				}()
				handle(ctx, conn)
			}()
		default:
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_, _ = fmt.Fprintf(conn, "%s\r\n", overloadReply)
			_ = conn.Close()
		}
	}
}
