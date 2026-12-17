package client

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/orgmio/mio/config"
	"github.com/orgmio/mio/protocol"
)

// early 路径的时限必须明显短于普通拨号：early 的价值是抢跑，
// 坏链路（QUIC 被 QoS/丢包、TCP 被 RST）下等满 replyTimeout 只会让
// 浏览器多并发连接全部排队卡死，且失败不触发传输降级。
var (
	earlyOpenTimeout  = 5 * time.Second // 打开流+写出请求
	earlyReplyTimeout = 5 * time.Second // 等待服务端连接应答
)

// quicHealth 记录 QUIC 会话的连续失败。连接没断（KeepAlive 还能通）
// 不等于可用：被 QoS 压到几十 KB/s 时应答会持续超时，必须主动降级。
type quicHealth struct {
	mu       sync.Mutex
	failures int
}

const quicFailureThreshold = 3

// recordFailure 记一次失败，达到阈值返回 true（应降级该会话）。
func (h *quicHealth) recordFailure() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.failures++
	return h.failures >= quicFailureThreshold
}

func (h *quicHealth) recordSuccess() {
	h.mu.Lock()
	h.failures = 0
	h.mu.Unlock()
}

type earlySupport struct {
	once      sync.Once
	confirmed atomic.Bool
}

func (s *earlySupport) probe(ctx context.Context, dial func(context.Context, protocol.StreamRequest) (net.Conn, error)) {
	s.once.Do(func() {
		go func() {
			ctx, cancel := context.WithTimeout(ctx, replyTimeout)
			defer cancel()
			conn, err := dial(ctx, protocol.StreamRequest{ProbeEarlyTCP: true})
			if err == nil {
				s.confirmed.Store(true)
				conn.Close()
			}
		}()
	})
}

type earlyConn struct {
	net.Conn
	readMu        sync.Mutex
	deadlineMu    sync.Mutex
	replyDeadline time.Time
	readDeadline  time.Time
	replyErr      error
	closed        atomic.Bool
	onFailure     func()
	onReply       func(error)
	// onReplyInternal 由 DialEarly 设置做健康计数；onReply 会被
	// SOCKS5 层覆写做日志，不能依赖它。
	onReplyInternal func(error)
}

func (c *earlyConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

func (c *earlyConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := c.readReply(); err != nil {
		return 0, err
	}
	return c.Conn.Read(p)
}

func (c *earlyConn) readReply() error {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.replyDeadline.IsZero() {
		return c.replyErr
	}
	if c.closed.Load() {
		c.deadlineMu.Lock()
		c.replyDeadline = time.Time{}
		c.replyErr = net.ErrClosed
		c.deadlineMu.Unlock()
		return net.ErrClosed
	}
	err := protocol.ReadReply(c.Conn)
	// 调用方可重新设置较短的截止时间，然后重试读取应答。
	if errors.Is(err, os.ErrDeadlineExceeded) && time.Now().Before(c.replyDeadline) && !c.closed.Load() {
		return err
	}
	c.deadlineMu.Lock()
	c.replyDeadline = time.Time{}
	c.replyErr = err
	c.Conn.SetReadDeadline(c.readDeadline)
	c.deadlineMu.Unlock()
	localClosed := c.closed.Load()
	if err != nil {
		if !localClosed && c.onFailure != nil {
			c.onFailure()
		}
		c.Conn.Close()
	}
	if !localClosed && c.onReplyInternal != nil {
		c.onReplyInternal(err)
	}
	if !localClosed && c.onReply != nil {
		c.onReply(err)
	}
	return err
}

func (c *earlyConn) SetReadDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	c.readDeadline = t
	if !c.replyDeadline.IsZero() && (t.IsZero() || c.replyDeadline.Before(t)) {
		t = c.replyDeadline
	}
	return c.Conn.SetReadDeadline(t)
}

func (c *earlyConn) SetDeadline(t time.Time) error {
	return errors.Join(c.SetReadDeadline(t), c.Conn.SetWriteDeadline(t))
}

func (c *earlyConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *earlyConn) ReadFrom(r io.Reader) (int64, error) {
	return io.Copy(c.Conn, r)
}

func (c *earlyConn) WriteTo(w io.Writer) (int64, error) {
	if err := c.readReply(); err != nil {
		return 0, err
	}
	if wt, ok := c.Conn.(io.WriterTo); ok {
		return wt.WriteTo(w)
	}
	return io.Copy(w, c.Conn)
}

// DialEarly 在此前选定且支持提前发送 TCP 数据的会话上，允许在收到目标连接应答前写入。
// 连接目标时发生的错误可能在调用 Read 时返回。
func (d *Dialer) DialEarly(ctx context.Context, target string) (net.Conn, error) {
	d.early.Store(true)
	// 池中选活跃流最少且 early 已确认的会话；一条都没确认时
	// 落入普通 Dial，由 openQUIC 触发各会话的 early 探测。
	session := d.selectedEarlyQUIC()
	useTCP := d.transport == config.TransportTCP ||
		(d.transport == config.TransportAuto && d.selectedQUIC() == nil)
	if d.ctx.Err() != nil || ctx.Err() != nil {
		return d.Dial(ctx, target)
	}

	openCtx, cancel := context.WithTimeout(ctx, earlyOpenTimeout)
	defer cancel()
	var conn net.Conn
	if useTCP {
		if session := d.tcp.earlySession(); session != nil {
			var err error
			conn, err = session.DialEarly(openCtx, target)
			if err != nil {
				// 不再吞掉失败：该会话的 early 能力已不可信，
				// 取消确认，后续连接走普通 Dial 重新探测。
				session.early.confirmed.Store(false)
				slog.Warn("outbound/mio: TCP early dial failed, falling back", "target", target, "err", err)
			}
		}
	} else if session != nil && session.alive() {
		// OpenStreamSync 带超时等待流名额；旧代码用非阻塞 OpenStream，
		// 失败后落入 Dial，Dial 里 OpenStreamSync 等满 dialTimeLimit(25s)。
		release := session.acquire()
		stream, openErr := session.conn.OpenStreamSync(openCtx)
		if openErr != nil {
			release()
			if d.noteQUICFailure(session) {
				return d.Dial(ctx, target)
			}
			return nil, openErr
		}
		var err error
		conn, err = session.requestOnStream(openCtx, stream, protocol.StreamRequest{Target: target}, true)
		if err != nil {
			release()
			if d.noteQUICFailure(session) {
				return d.Dial(ctx, target)
			}
			return nil, err
		}
		conn = &trackedConn{Conn: conn, release: release}
	}
	if conn == nil {
		return d.Dial(ctx, target)
	}
	early := &earlyConn{
		Conn: conn, replyDeadline: time.Now().Add(earlyReplyTimeout),
	}
	if !useTCP {
		// udp 模式同样做健康计数：坏会话摘除后由池退避重建，
		// 新连接自动分配到其余会话。
		early.onReplyInternal = func(err error) {
			if err == nil {
				session.health.recordSuccess()
				return
			}
			d.noteQUICFailure(session)
		}
	}
	conn.SetReadDeadline(early.replyDeadline)
	return early, nil
}

// noteQUICFailure 记录一次 QUIC 失败；连接已断或连续失败达阈值时
// 降级该会话（quicFailed 负责摘除并安排重试），返回是否已降级。
func (d *Dialer) noteQUICFailure(session *quicSession) bool {
	if !session.alive() || session.health.recordFailure() {
		d.quicFailed(session)
		d.mu.Lock()
		defer d.mu.Unlock()
		for _, slot := range d.slots {
			if slot.session == session {
				return false
			}
		}
		return true
	}
	return false
}
