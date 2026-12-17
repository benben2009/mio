package client

import (
	"context"
	"log/slog"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apernet/quic-go"

	"github.com/orgmio/mio/config"
	"github.com/orgmio/mio/protocol"
)

// DefaultQUICSessions 是 QUIC 会话池的默认大小。单条 QUIC 连接在
// 丢包链路上所有流共享拥塞窗口，一条大流停滞会队头阻塞其余流；
// 多条会话把流分散到独立的拥塞控制实例上。
const DefaultQUICSessions = 4

// MaxQUICSessions 是 quic_sessions 配置的上限，防止误配耗尽资源。
const MaxQUICSessions = 16

func normalizeQUICSessions(n int) int {
	if n <= 0 {
		return DefaultQUICSessions
	}
	return min(n, MaxQUICSessions)
}

// quicSession 是到服务端的一条长连接，每个代理连接占用其上的一个 stream。
// 池中每条会话独立做 early 探测与健康计数，互不影响。
type quicSession struct {
	conn      *quic.Conn
	transport *quic.Transport
	udp       *net.UDPConn
	mux       *protocol.DatagramMux
	closeOnce sync.Once
	early     earlySupport
	health    quicHealth

	// ctx 在连接关闭时取消；dial 成功后由 conn.Context() 赋值。
	// 独立字段使池逻辑可在无真实连接时测试。
	ctx context.Context
	// active 是当前占用本会话的代理流数，分配时选最少者。
	active atomic.Int64
	// port 是本会话的目的端口（端口跳跃时各会话不同）。
	port int
}

func (s *quicSession) alive() bool {
	return s.ctx == nil || s.ctx.Err() == nil
}

func (s *quicSession) Close() {
	s.closeOnce.Do(func() {
		if s.conn != nil {
			s.conn.CloseWithError(0, "")
		}
		if s.transport != nil {
			s.transport.Close()
		}
		if s.udp != nil {
			s.udp.Close()
		}
	})
}

// acquire 登记一条新流占用本会话，返回释放函数（幂等）。
// 成功建立的连接用 trackedConn 包装，Close 时自动释放。
func (s *quicSession) acquire() func() {
	s.active.Add(1)
	var once sync.Once
	return func() { once.Do(func() { s.active.Add(-1) }) }
}

type trackedConn struct {
	net.Conn
	release func()
}

func (c *trackedConn) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}

func (c *trackedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *trackedConn) CloseRead() error {
	if cr, ok := c.Conn.(interface{ CloseRead() error }); ok {
		return cr.CloseRead()
	}
	return nil
}

// quicSlot 是池中的一个位置：一条会话（或正在建立/退避等待重建）。
// 每槽独立退避，一条会话坏掉只摘除该槽，其余会话继续服务。
type quicSlot struct {
	session    *quicSession
	dialing    bool
	retryDelay time.Duration
	retryTimer *time.Timer
	// reservedPort 是正在拨号的会话预占的目的端口，避免池内撞端口；
	// lastPort 是上一条会话用过的端口，重建时尽量换新端口。
	reservedPort int
	lastPort     int
}

// pickQUICPortLocked 为一条新会话选目的端口：未配跳跃范围用 ServerPort；
// 配了范围则在范围内随机选，避开池内已用/预占端口与本槽上一端口
// （范围比池小时退化为随机选、仍避开上一端口）。调用方须持有 d.mu。
func (d *Dialer) pickQUICPortLocked(slot *quicSlot) int {
	lo, hi := d.peer.QUICPortLo, d.peer.QUICPortHi
	if lo <= 0 || hi < lo {
		return d.peer.ServerPort
	}
	used := make(map[int]bool)
	for _, other := range d.slots {
		if other.session != nil && other.session.port != 0 {
			used[other.session.port] = true
		}
		if other.reservedPort != 0 {
			used[other.reservedPort] = true
		}
	}
	var candidates []int
	for port := lo; port <= hi; port++ {
		if !used[port] && port != slot.lastPort {
			candidates = append(candidates, port)
		}
	}
	if len(candidates) == 0 {
		// 范围已被池占满：至少换一个不同于上一条的端口。
		for port := lo; port <= hi; port++ {
			if port != slot.lastPort {
				candidates = append(candidates, port)
			}
		}
	}
	if len(candidates) == 0 {
		return lo
	}
	return candidates[rand.IntN(len(candidates))]
}

// broadcastLocked 唤醒等待池状态变化的 goroutine。调用方须持有 d.mu。
func (d *Dialer) broadcastLocked() {
	close(d.poolChanged)
	d.poolChanged = make(chan struct{})
}

// pickQUICLocked 返回活跃流最少的存活会话；preferEarly 时只在
// early 已确认的会话中选。无可用会话返回 nil。调用方须持有 d.mu。
func (d *Dialer) pickQUICLocked(preferEarly bool) *quicSession {
	var best *quicSession
	for _, slot := range d.slots {
		s := slot.session
		if s == nil || !s.alive() {
			continue
		}
		if preferEarly && !s.early.confirmed.Load() {
			continue
		}
		if best == nil || s.active.Load() < best.active.Load() {
			best = s
		}
	}
	return best
}

func (d *Dialer) poolSizeLocked() int {
	n := 0
	for _, slot := range d.slots {
		if slot.session != nil && slot.session.alive() {
			n++
		}
	}
	return n
}

// startPoolLocked 为所有空槽启动拨号（跳过退避中的槽）。
// 调用方须持有 d.mu。
func (d *Dialer) startPoolLocked() {
	if d.ctx.Err() != nil {
		return
	}
	for _, slot := range d.slots {
		d.startSlotLocked(slot)
	}
}

func (d *Dialer) startSlotLocked(slot *quicSlot) {
	if slot.session != nil {
		if slot.session.alive() {
			return
		}
		// 连接已断但摘除回调还没跑：先清掉再重拨。
		slot.session = nil
	}
	if slot.dialing || slot.retryTimer != nil {
		return
	}
	slot.dialing = true
	slot.reservedPort = d.pickQUICPortLocked(slot)
	go d.connectQUIC(slot, slot.reservedPort)
}

func (d *Dialer) connectQUIC(slot *quicSlot, port int) {
	session, err := dialQUIC(d.ctx, d.peer, port)
	d.mu.Lock()
	slot.dialing = false
	slot.reservedPort = 0
	slot.lastPort = port
	if err == nil && d.ctx.Err() != nil {
		err = d.ctx.Err()
	}
	if err == nil {
		wasEmpty := d.poolSizeLocked() == 0
		session.port = port
		slot.session = session
		slot.retryDelay = 0
		d.lastQUICErr = nil
		if d.early.Load() {
			session.early.probe(session.conn.Context(), session.dialStream)
		}
		context.AfterFunc(session.conn.Context(), func() { d.quicFailed(session) })
		if wasEmpty && d.transport == config.TransportAuto {
			slog.Info("outbound/mio: transport selected", "transport", "QUIC")
		}
		slog.Info("outbound/mio: QUIC pool session ready", "pool", d.poolSizeLocked(), "of", len(d.slots))
	} else {
		d.lastQUICErr = err
		d.scheduleRetryLocked(slot)
	}
	d.broadcastLocked()
	d.mu.Unlock()
	if err != nil && session != nil {
		session.Close()
	}
}

// waitQUICSession 启动池并等待至少一条会话可用（udp 模式与
// auto 模式 TCP 失败后的回退共用）。全部槽都在退避且无会话时
// 返回最近一次拨号错误，不无限等待。
func (d *Dialer) waitQUICSession(ctx context.Context) (*quicSession, error) {
	for {
		d.mu.Lock()
		if err := d.ctx.Err(); err != nil {
			d.mu.Unlock()
			return nil, err
		}
		if s := d.pickQUICLocked(false); s != nil {
			d.mu.Unlock()
			return s, nil
		}
		d.startPoolLocked()
		dialing := false
		for _, slot := range d.slots {
			if slot.dialing {
				dialing = true
				break
			}
		}
		if !dialing {
			err := d.lastQUICErr
			d.mu.Unlock()
			if err == nil {
				err = context.DeadlineExceeded
			}
			return nil, err
		}
		changed := d.poolChanged
		d.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}
