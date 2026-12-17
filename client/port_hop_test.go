package client

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/orgmio/mio/config"
	"github.com/orgmio/mio/protocol"
	"github.com/orgmio/mio/server"
)

// 池内选端口应分散不重复，重建避开上一端口；未配范围用 ServerPort。
func TestPickQUICPortDistinct(t *testing.T) {
	peer := protocol.Peer{ServerPort: 61443, QUICPortLo: 61443, QUICPortHi: 61542}
	d := newDialer(peer, config.TransportUDP, 8)
	defer d.Close()

	d.mu.Lock()
	seen := make(map[int]bool)
	for _, slot := range d.slots {
		port := d.pickQUICPortLocked(slot)
		if port < 61443 || port > 61542 {
			t.Fatalf("port %d out of range", port)
		}
		if seen[port] {
			t.Fatalf("duplicate port %d in pool", port)
		}
		seen[port] = true
		slot.reservedPort = port
	}
	// 重建：上一端口不再被选中。
	slot := d.slots[0]
	slot.reservedPort = 0
	slot.lastPort = 61450
	for range 50 {
		if got := d.pickQUICPortLocked(slot); got == 61450 {
			t.Fatal("rebuild picked same port as previous session")
		}
	}
	d.mu.Unlock()

	plain := newDialer(protocol.Peer{ServerPort: 443}, config.TransportUDP, 2)
	defer plain.Close()
	plain.mu.Lock()
	defer plain.mu.Unlock()
	if got := plain.pickQUICPortLocked(plain.slots[0]); got != 443 {
		t.Fatalf("no range: got %d, want 443", got)
	}
}

// 服务端在范围内多端口监听，客户端池会话分散到不同端口且都能代理流量。
func TestPortHoppingIntegration(t *testing.T) {
	priv, pub, err := protocol.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	pubKey, err := protocol.ParsePublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	// 找两个连续空闲 UDP 端口。
	var lo int
	for range 20 {
		c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
		if err != nil {
			t.Fatal(err)
		}
		lo = c.LocalAddr().(*net.UDPAddr).Port
		c.Close()
		if lo+1 <= 65535 {
			break
		}
	}
	hi := lo + 1

	// 本地 echo 作为代理目标（经 SetDialContext 绕开出站过滤）。
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			conn, err := echo.Accept()
			if err != nil {
				return
			}
			go io.Copy(conn, conn)
		}
	}()

	srv, err := server.New(config.Inbound{
		Listen: "127.0.0.1", ListenPort: lo,
		ListenPortRange: fmt.Sprintf("%d-%d", lo, hi),
		Dest:            "one.one.one.one", DestPort: 443,
		PrivateKey: priv, Transport: config.TransportUDP,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.SetDialContext(func(ctx context.Context, network, address string) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, "tcp", echo.Addr().String())
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ctx)
	defer srv.Close()

	d := newDialer(protocol.Peer{
		Server: "127.0.0.1", ServerPort: lo,
		QUICPortLo: lo, QUICPortHi: hi,
		Dest: "one.one.one.one", PublicKey: pubKey,
	}, config.TransportUDP, 2)
	defer d.Close()

	// 两条会话都建好且端口不同、都在范围内。
	deadline := time.Now().Add(10 * time.Second)
	for {
		d.mu.Lock()
		ports := make(map[int]bool)
		for _, slot := range d.slots {
			if slot.session != nil {
				ports[slot.session.port] = true
			}
		}
		d.mu.Unlock()
		// 先触发建池。
		conn, err := d.Dial(context.Background(), "example.com:80")
		if err != nil && strings.Contains(err.Error(), "operation not permitted") {
			t.Skipf("sandbox blocks UDP sendmsg: %v", err)
		}
		if err == nil {
			conn.Write([]byte("ping"))
			buf := make([]byte, 4)
			conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ping" {
				t.Fatalf("echo through hopping port: %q %v", buf, err)
			}
			conn.Close()
		}
		if len(ports) == 2 {
			for port := range ports {
				if port != lo && port != hi {
					t.Fatalf("session port %d out of range %d-%d", port, lo, hi)
				}
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("pool sessions ports = %v, want both %d and %d (dial err %v)", ports, lo, hi, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
