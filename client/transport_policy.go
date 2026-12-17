package client

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"net"
	"time"

	"github.com/orgmio/mio/config"
	"github.com/orgmio/mio/protocol"
)

func nextRetryDelay(previous time.Duration) time.Duration {
	if previous == 0 {
		return 5 * time.Second
	}
	return min(previous*3, 5*time.Minute)
}

// openQUIC 在指定会话上打开一条流。fallbackTCP 为 true（auto 模式）
// 时打开流失败回退 TCP；udp 模式不回退，错误直接返回由调用方
// 换一条会话重试。成功返回的连接已登记活跃流计数。
func (d *Dialer) openQUIC(ctx context.Context, session *quicSession, request protocol.StreamRequest, fallbackTCP bool) (net.Conn, error) {
	if d.early.Load() {
		session.early.probe(session.conn.Context(), session.dialStream)
	}
	release := session.acquire()

	// 打开流只等 earlyOpenTimeout：流名额/窗口被坏链路占满时
	// 不能等满 dialTimeLimit，超时即记失败并回退。
	openCtx, cancel := context.WithTimeout(ctx, earlyOpenTimeout)
	stream, err := session.conn.OpenStreamSync(openCtx)
	cancel()
	if err != nil {
		release()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		d.noteQUICFailure(session)
		if fallbackTCP {
			return d.tcp.dial(ctx, request, d.early.Load())
		}
		return nil, err
	}
	conn, err := session.requestOnStream(ctx, stream, request, false)
	if err != nil {
		release()
		d.noteQUICFailure(session)
		return nil, err
	}
	session.health.recordSuccess()
	return &trackedConn{Conn: conn, release: release}, nil
}

// startOnTCP establishes a TCP session first, triggers background QUIC
// pool probing once TCP is ready, and only falls back to waiting on
// QUIC if TCP fails.
func (d *Dialer) startOnTCP(ctx context.Context, request protocol.StreamRequest) (net.Conn, *protocol.DatagramMux, error) {
	if _, err := d.tcp.session(ctx); err != nil {
		if ctx.Err() != nil {
			return nil, nil, err
		}
		session, qerr := d.waitQUICSession(ctx)
		if qerr != nil {
			return nil, nil, errors.Join(err, qerr)
		}
		conn, err := d.openQUIC(ctx, session, request, false)
		if err != nil {
			return nil, nil, err
		}
		return conn, session.mux, nil
	}
	d.startProbe()
	conn, err := d.tcp.dial(ctx, request, d.early.Load())
	return conn, nil, err
}

// startProbe 在后台把会话池填满（已就绪/拨号中/退避中的槽跳过）。
func (d *Dialer) startProbe() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.startPoolLocked()
}

// scheduleRetryLocked 为单个槽安排退避重建。调用方须持有 d.mu。
func (d *Dialer) scheduleRetryLocked(slot *quicSlot) {
	if d.ctx.Err() != nil || slot.retryTimer != nil {
		return
	}
	slot.retryDelay = nextRetryDelay(slot.retryDelay)
	delay := slot.retryDelay - rand.N(slot.retryDelay/4)
	slot.retryTimer = time.AfterFunc(delay, func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		slot.retryTimer = nil
		if d.ctx.Err() == nil {
			d.startSlotLocked(slot)
			d.broadcastLocked()
		}
	})
	slog.Info("outbound/mio: QUIC retry scheduled", "delay", delay)
}

// quicFailed 摘除一条坏会话并安排该槽退避重建；其余会话不受影响。
// auto 模式下池被摘空时回退 TCP 并打日志。
func (d *Dialer) quicFailed(session *quicSession) {
	d.mu.Lock()
	removed := false
	for _, slot := range d.slots {
		if slot.session == session {
			slot.session = nil
			removed = true
			if d.ctx.Err() == nil {
				d.scheduleRetryLocked(slot)
			}
			break
		}
	}
	if removed {
		remaining := d.poolSizeLocked()
		slog.Info("outbound/mio: QUIC pool session removed", "pool", remaining, "of", len(d.slots))
		if remaining == 0 && d.transport == config.TransportAuto && d.ctx.Err() == nil {
			slog.Info("outbound/mio: transport selected", "transport", "TCP")
		}
		d.broadcastLocked()
	}
	d.mu.Unlock()
	if removed {
		session.Close()
	}
}

// selectedQUIC 返回活跃流最少的存活会话；没有可用会话返回 nil。
func (d *Dialer) selectedQUIC() *quicSession {
	if d.transport == config.TransportTCP {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.pickQUICLocked(false)
}

// selectedEarlyQUIC 返回活跃流最少且 early 已确认的会话。
func (d *Dialer) selectedEarlyQUIC() *quicSession {
	if d.transport == config.TransportTCP {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.pickQUICLocked(true)
}

func (d *Dialer) dialWithMux(ctx context.Context, request protocol.StreamRequest) (net.Conn, *protocol.DatagramMux, error) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeLimit)
	stop := context.AfterFunc(d.ctx, cancel)
	defer stop()
	defer cancel()
	if err := d.ctx.Err(); err != nil {
		return nil, nil, err
	}
	switch d.transport {
	case config.TransportTCP:
		conn, err := d.tcp.dial(ctx, request, d.early.Load())
		return conn, nil, err
	case config.TransportUDP:
		// 池中逐条尝试：一条会话打开流失败就换下一条，
		// 全部失败才把错误返回（坏会话由健康计数摘除重建）。
		var lastErr error
		for range len(d.slots) {
			session, err := d.waitQUICSession(ctx)
			if err != nil {
				return nil, nil, err
			}
			conn, err := d.openQUIC(ctx, session, request, false)
			if err == nil {
				return conn, session.mux, nil
			}
			lastErr = err
			if ctx.Err() != nil {
				return nil, nil, ctx.Err()
			}
		}
		return nil, nil, lastErr
	}

	if session := d.selectedQUIC(); session != nil {
		// 池未填满时顺手补拨空槽，不阻塞本次连接。
		d.startProbe()
		conn, err := d.openQUIC(ctx, session, request, true)
		if err != nil {
			return nil, nil, err
		}
		return conn, session.mux, nil
	}
	return d.startOnTCP(ctx, request)
}
