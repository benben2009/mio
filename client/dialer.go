// Package client 提供 MIO 客户端拨号器和 SOCKS5 代理入口。
//
// 使用 [NewDialer] 创建可复用的拨号器，通过 [Dialer.Dial] 连接 TCP 目标，
// 或通过 [Dialer.ListenUDP] 建立 UDP 关联。使用完毕后调用 [Dialer.Close]。
// 需要本地 SOCKS5 监听端口时，使用 [NewSOCKS5]。
package client

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/orgmio/mio/config"
	"github.com/orgmio/mio/protocol"
)

const dialTimeLimit = 25 * time.Second

// Dialer 最初使用 TCP，让首选传输先尝试打开请求所需的流。
// TCP 使用期间定期验证 QUIC 会话，成功后用于后续请求。
type Dialer struct {
	peer      protocol.Peer
	tcp       *tcpPool
	transport config.Transport
	ctx       context.Context
	cancel    context.CancelFunc
	early     atomic.Bool

	mu          sync.Mutex
	slots       []*quicSlot
	poolChanged chan struct{}
	lastQUICErr error
}

func NewDialer(peer protocol.Peer) *Dialer {
	return newDialer(peer, config.TransportAuto, DefaultQUICSessions)
}

// newDialer 创建拨号器。quicSessions 为 QUIC 会话池大小
// （<=0 用默认值，1 为旧的单会话行为）。
func newDialer(peer protocol.Peer, transport config.Transport, quicSessions int) *Dialer {
	ctx, cancel := context.WithCancel(context.Background())
	d := &Dialer{peer: peer, transport: transport, ctx: ctx, cancel: cancel,
		poolChanged: make(chan struct{})}
	for range normalizeQUICSessions(quicSessions) {
		d.slots = append(d.slots, &quicSlot{})
	}
	d.tcp = newTCPPool(ctx, peer, &d.early)
	return d
}

func (d *Dialer) Dial(ctx context.Context, target string) (net.Conn, error) {
	return d.dial(ctx, protocol.StreamRequest{Target: target})
}

func (d *Dialer) dial(ctx context.Context, request protocol.StreamRequest) (net.Conn, error) {
	conn, _, err := d.dialWithMux(ctx, request)
	return conn, err
}

// Close 取消尚未完成的拨号，并关闭两种传输。
func (d *Dialer) Close() {
	d.cancel()
	d.mu.Lock()
	var sessions []*quicSession
	for _, slot := range d.slots {
		if slot.retryTimer != nil {
			slot.retryTimer.Stop()
			slot.retryTimer = nil
		}
		if slot.session != nil {
			sessions = append(sessions, slot.session)
			slot.session = nil
		}
	}
	d.broadcastLocked()
	d.mu.Unlock()
	for _, s := range sessions {
		s.Close()
	}
	d.tcp.close()
}
