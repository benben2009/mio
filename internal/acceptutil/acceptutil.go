// Package acceptutil 提供 Accept 循环的临时错误退避，避免 EMFILE 等临时错误杀死整个服务。
package acceptutil

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"syscall"
	"time"
)

const (
	minDelay = 5 * time.Millisecond
	maxDelay = time.Second
)

// Backoff 记录连续 Accept 失败次数并指数退避。
type Backoff struct {
	delay time.Duration
}

// Reset 在 Accept 成功后调用，清零退避。
func (b *Backoff) Reset() { b.delay = 0 }

// Wait 判断 err 是否为临时错误：是则退避等待后返回 true（应继续 Accept），
// listener 关闭、ctx 取消或永久错误返回 false（应退出循环）。
func (b *Backoff) Wait(ctx context.Context, err error) bool {
	if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
		return false
	}
	if !isTemporary(err) {
		return false
	}
	if b.delay == 0 {
		b.delay = minDelay
	} else if b.delay *= 2; b.delay > maxDelay {
		b.delay = maxDelay
	}
	slog.Warn("accept: temporary error, backing off", "err", err, "delay", b.delay)
	timer := time.NewTimer(b.delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func isTemporary(err error) bool {
	if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) ||
		errors.Is(err, syscall.ECONNABORTED) || errors.Is(err, syscall.EINTR) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Temporary() //nolint:staticcheck // Temporary 已弃用但仍可识别临时网络错误
}
