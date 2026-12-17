package client

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/orgmio/mio/protocol"
)

var errTestCooldown = errors.New("cooldown")

// 坏链路下服务端应答永不到达时，earlyConn.Read 必须在
// earlyReplyTimeout 内失败（旧代码等 replyTimeout=15s），
// 且健康计数回调 onReplyInternal 必须被调用，即使 onReply
// 已被 SOCKS5 层覆写。
func TestEarlyConnReplyTimeout(t *testing.T) {
	old := earlyReplyTimeout
	earlyReplyTimeout = 200 * time.Millisecond
	defer func() { earlyReplyTimeout = old }()

	client, server := net.Pipe()
	defer server.Close()
	var internalErr atomic.Value
	early := &earlyConn{
		Conn:          client,
		replyDeadline: time.Now().Add(earlyReplyTimeout),
		onReplyInternal: func(err error) {
			internalErr.Store(err)
		},
	}
	// 模拟 socks5.go 覆写 onReply 做日志
	early.onReply = func(error) {}
	client.SetReadDeadline(early.replyDeadline)

	start := time.Now()
	_, err := early.Read(make([]byte, 1))
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected reply timeout error")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("read blocked too long: %v", elapsed)
	}
	if internalErr.Load() == nil {
		t.Fatal("onReplyInternal not called")
	}
}

// 多并发 early 连接同时等不到应答时应一起快速失败，
// 而不是串行卡死（浏览器多连接场景的最小复现）。
func TestEarlyConnConcurrentReplyTimeout(t *testing.T) {
	old := earlyReplyTimeout
	earlyReplyTimeout = 200 * time.Millisecond
	defer func() { earlyReplyTimeout = old }()

	const n = 32
	var wg sync.WaitGroup
	start := time.Now()
	for range n {
		client, server := net.Pipe()
		early := &earlyConn{
			Conn:          client,
			replyDeadline: time.Now().Add(earlyReplyTimeout),
		}
		client.SetReadDeadline(early.replyDeadline)
		wg.Go(func() {
			defer server.Close()
			if _, err := early.Read(make([]byte, 1)); err == nil {
				t.Error("expected error")
			}
		})
	}
	wg.Wait()
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("concurrent reads blocked too long: %v", elapsed)
	}
}

func TestQUICHealthThreshold(t *testing.T) {
	var h quicHealth
	for i := 1; i < quicFailureThreshold; i++ {
		if h.recordFailure() {
			t.Fatalf("downgraded early at %d failures", i)
		}
	}
	h.recordSuccess() // 成功清零
	for i := 1; i < quicFailureThreshold; i++ {
		if h.recordFailure() {
			t.Fatalf("downgraded early at %d failures after reset", i)
		}
	}
	if !h.recordFailure() {
		t.Fatal("expected downgrade at threshold")
	}
}

// TCP 建连失败冷却期内，session() 应立即返回缓存错误，
// 不再发起新的握手尝试。
func TestTCPPoolFailCooldown(t *testing.T) {
	ctx := t.Context()
	pool := newTCPPool(ctx, protocol.Peer{}, nil)
	pool.lastFail = time.Now()
	pool.failErr = errTestCooldown
	start := time.Now()
	_, err := pool.session(ctx)
	if err != errTestCooldown {
		t.Fatalf("expected cached error, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("cooldown path blocked: %v", elapsed)
	}
	if pool.dialing != nil {
		t.Fatal("cooldown should not start a dial attempt")
	}
}
