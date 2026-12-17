package server

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/apernet/quic-go"

	"github.com/orgmio/mio/internal/acceptutil"
	"github.com/orgmio/mio/protocol"
	"github.com/orgmio/mio/protocol/congestion"
	"github.com/orgmio/mio/protocol/quicauth"
)

const (
	quicHandshakeIdleTimeout = 8 * time.Second
	maxUnauthQUICConns       = 64
)

// quicEndpoint 是一个 UDP 端口上的 demux + QUIC listener。
type quicEndpoint struct {
	sock      *net.UDPConn
	demux     *demux
	transport *quic.Transport
	listener  *quic.Listener
	demuxDone chan struct{}
}

// startQUIC 在 UDP 端口上监听：带有效标记的流量由 quic-go 处理，其余转发给真站。
// 配了 listen_port_range 时范围内每端口各起一个 endpoint（端口跳跃），
// 共用证书、ReplayCache 与未认证上限；TCP 仍只听 listen_port。
// 监听成功后返回接受连接的循环，由调用方运行，直到 ctx 结束。
func (s *Server) startQUIC(ctx context.Context) (func() error, error) {
	cert, err := selfSignedCert(s.cfg.Dest)
	if err != nil {
		return nil, err
	}
	replay := quicauth.NewReplayCache(s.key.PublicKey())
	dest := net.JoinHostPort(s.cfg.Dest, strconv.Itoa(s.cfg.DestPort))
	ports := s.cfg.QUICPorts()

	ctx, cancel := context.WithCancel(ctx)
	var endpoints []*quicEndpoint
	closeAll := func() {
		for _, ep := range endpoints {
			ep.sock.Close()
			ep.demux.virtual.Close()
			ep.listener.Close()
			ep.transport.Close()
		}
		for _, ep := range endpoints {
			<-ep.demuxDone
		}
	}
	for _, port := range ports {
		address := net.JoinHostPort(s.cfg.Listen, strconv.Itoa(port))
		udpAddr, err := net.ResolveUDPAddr("udp", address)
		if err != nil {
			cancel()
			closeAll()
			return nil, err
		}
		sock, err := net.ListenUDP("udp", udpAddr)
		if err != nil {
			cancel()
			closeAll()
			return nil, err
		}
		d := newDemuxWithReplay(sock, replay, dest)
		transport := &quic.Transport{Conn: d.virtual}
		listener, err := transport.Listen(&tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"h3"},
			MinVersion:   tls.VersionTLS13,
		}, &quic.Config{
			HandshakeIdleTimeout: quicHandshakeIdleTimeout,
			MaxIdleTimeout:       60 * time.Second,
			// 窗口在建连时由 Config 决定、认证后无法放大，只能靠 auto-tuning 在 Initial→Max 间增长；
			// 取小 Initial 限制未认证连接的内存占用，Max 8MB 在 105ms RTT 下单连接上限约 76Mbps，够用。
			InitialStreamReceiveWindow:     256 << 10,
			MaxStreamReceiveWindow:         4 << 20,
			InitialConnectionReceiveWindow: 1 << 20,
			MaxConnectionReceiveWindow:     8 << 20,
			MaxIncomingStreams:             protocol.MaxSessionStreams,
			MaxIncomingUniStreams:          -1, // 协议不使用单向流
			EnableDatagrams:                true,
		})
		if err != nil {
			sock.Close()
			cancel()
			closeAll()
			return nil, err
		}
		ep := &quicEndpoint{sock: sock, demux: d, transport: transport, listener: listener, demuxDone: make(chan struct{})}
		endpoints = append(endpoints, ep)
		go func() {
			defer close(ep.demuxDone)
			d.run(ctx)
		}()
	}
	if len(ports) == 1 {
		slog.Info("inbound/mio: udp server started at " + endpoints[0].sock.LocalAddr().String())
	} else {
		slog.Info("inbound/mio: udp server started (port hopping)", "ports", ports[0], "to", ports[len(ports)-1], "count", len(ports))
	}

	done := make(chan struct{})
	go func() {
		<-ctx.Done()
		closeAll()
		close(done)
	}()
	s.closeQUIC = func() {
		cancel()
		<-done
	}
	unauthQUIC := newUnauthTracker(maxUnauthQUICConns)
	return func() error {
		var clients sync.WaitGroup
		defer clients.Wait()
		defer cancel()
		errCh := make(chan error, len(endpoints))
		for _, ep := range endpoints {
			go func(ep *quicEndpoint) {
				var backoff acceptutil.Backoff
				for {
					conn, err := ep.listener.Accept(ctx)
					if err != nil {
						if ctx.Err() != nil {
							errCh <- nil
							return
						}
						if backoff.Wait(ctx, err) {
							continue
						}
						errCh <- err
						return
					}
					backoff.Reset()
					release := unauthQUIC.track(func() { conn.CloseWithError(0, "") })
					clients.Go(func() { s.handleQUIC(ctx, conn, release) })
				}
			}(ep)
		}
		// 任一端口 accept 永久失败即整体退出（ctx 取消时各端口返回 nil）。
		var firstErr error
		for range endpoints {
			if err := <-errCh; err != nil && firstErr == nil {
				firstErr = err
				cancel()
			}
		}
		return firstErr
	}, nil
}

func (s *Server) handleQUIC(ctx context.Context, conn *quic.Conn, releaseAuth func()) {
	ctx, cancel := context.WithCancel(ctx)
	var streams sync.WaitGroup
	defer streams.Wait()
	defer cancel()
	defer conn.CloseWithError(0, "")
	defer releaseAuth()

	congestion.UseCubo(conn)
	if err := s.authQUIC(ctx, conn); err != nil {
		slog.Debug("inbound/mio: quic auth from "+conn.RemoteAddr().String(), "err", err)
		return
	}
	releaseAuth()
	releaseSession, ok := s.sessions.acquire(remoteIP(conn.RemoteAddr()))
	if !ok {
		slog.Warn("inbound/mio: quic session limit reached", "remote", conn.RemoteAddr().String())
		return
	}
	defer releaseSession()
	mux := protocol.NewDatagramMux(conn)
	streams.Go(func() { mux.Run(ctx) })
	for {
		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		client := protocol.NewStreamConn(stream, func() { stream.CancelRead(0) }, conn.LocalAddr(), conn.RemoteAddr())
		streams.Go(func() { s.proxyWithMux(ctx, client, mux) })
	}
}

// authQUIC 校验客户端在首条流 上发来的临时公钥与证明（绑定 TLS 导出密钥），并回送只有持有私钥才能算出的服务端证明。
func (s *Server) authQUIC(ctx context.Context, conn *quic.Conn) error {
	authCtx, cancel := context.WithTimeout(ctx, quicauth.Timeout)
	defer cancel()
	stream, err := conn.AcceptStream(authCtx)
	if err != nil {
		return err
	}
	if stream.StreamID() != 0 {
		stream.CancelRead(0)
		stream.CancelWrite(0)
		return errors.New("unexpected quic auth stream id")
	}
	defer stream.CancelRead(0)
	stream.SetDeadline(time.Now().Add(quicauth.Timeout))

	got := make([]byte, quicauth.ClientMessageSize)
	if _, err := io.ReadFull(stream, got); err != nil {
		return err
	}
	state := conn.ConnectionState()
	exporter, err := state.TLS.ExportKeyingMaterial(quicauth.ExporterLabel, nil, 32)
	if err != nil {
		return err
	}
	reply, err := quicauth.ServerAuth(s.key, exporter, got)
	if err != nil {
		return err
	}
	if _, err := stream.Write(reply); err != nil {
		return err
	}
	return stream.Close()
}
