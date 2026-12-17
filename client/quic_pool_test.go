package client

import (
	"context"
	"net"
	"testing"

	"github.com/orgmio/mio/config"
	"github.com/orgmio/mio/protocol"
)

func fakeSession(active int64, earlyConfirmed bool) *quicSession {
	s := &quicSession{ctx: context.Background()}
	s.active.Store(active)
	s.early.confirmed.Store(earlyConfirmed)
	return s
}

func poolDialer(transport config.Transport, sessions ...*quicSession) *Dialer {
	d := newDialer(protocol.Peer{}, transport, len(sessions))
	for i, s := range sessions {
		d.slots[i].session = s
	}
	return d
}

// 分配应选活跃流最少的会话；early 选择只看已确认的会话。
func TestPoolPickLeastActive(t *testing.T) {
	a := fakeSession(5, true)
	b := fakeSession(1, false)
	c := fakeSession(3, true)
	d := poolDialer(config.TransportUDP, a, b, c)
	defer d.Close()

	if got := d.selectedQUIC(); got != b {
		t.Fatalf("selectedQUIC = %p, want least active %p", got, b)
	}
	if got := d.selectedEarlyQUIC(); got != c {
		t.Fatalf("selectedEarlyQUIC = %p, want least active confirmed %p", got, c)
	}
	// 活跃数变化后分配随之转移。
	b.active.Store(9)
	if got := d.selectedQUIC(); got != c {
		t.Fatalf("after load shift selectedQUIC = %p, want %p", got, c)
	}
}

// 连接已断的会话不参与分配。
func TestPoolPickSkipsDead(t *testing.T) {
	dead := fakeSession(0, true)
	ctx, cancel := context.WithCancel(context.Background())
	dead.ctx = ctx
	cancel()
	alive := fakeSession(7, true)
	d := poolDialer(config.TransportUDP, dead, alive)
	defer d.Close()

	if got := d.selectedQUIC(); got != alive {
		t.Fatalf("selectedQUIC = %p, want alive %p", got, alive)
	}
}

// 摘除一条坏会话不影响其余会话，且该槽安排了退避重建。
func TestPoolRemoveOneSession(t *testing.T) {
	a := fakeSession(0, true)
	b := fakeSession(0, true)
	c := fakeSession(0, true)
	d := poolDialer(config.TransportAuto, a, b, c)
	defer d.Close()

	d.quicFailed(b)

	d.mu.Lock()
	if d.slots[1].session != nil {
		t.Fatal("failed session not removed from slot")
	}
	if d.slots[1].retryTimer == nil {
		t.Fatal("removed slot should schedule rebuild")
	}
	if d.slots[0].session != a || d.slots[2].session != c {
		t.Fatal("other sessions must stay")
	}
	d.mu.Unlock()
	if got := d.selectedQUIC(); got == nil || got == b {
		t.Fatalf("selectedQUIC after removal = %p", got)
	}
}

// 健康计数达阈值只摘除该会话（noteQUICFailure 返回已摘除）。
func TestPoolHealthDemotionIsPerSession(t *testing.T) {
	bad := fakeSession(0, true)
	good := fakeSession(0, true)
	d := poolDialer(config.TransportUDP, bad, good)
	defer d.Close()

	for i := 1; i < quicFailureThreshold; i++ {
		if d.noteQUICFailure(bad) {
			t.Fatalf("demoted early at %d failures", i)
		}
	}
	if !d.noteQUICFailure(bad) {
		t.Fatal("expected demotion at threshold")
	}
	if got := d.selectedQUIC(); got != good {
		t.Fatalf("selectedQUIC = %p, want good %p", got, good)
	}
}

// trackedConn 关闭时活跃计数减一且只减一次。
func TestTrackedConnReleaseOnce(t *testing.T) {
	s := fakeSession(0, true)
	release := s.acquire()
	_, server := net.Pipe()
	defer server.Close()
	client, _ := net.Pipe()
	conn := &trackedConn{Conn: client, release: release}
	if s.active.Load() != 1 {
		t.Fatalf("active = %d, want 1", s.active.Load())
	}
	conn.Close()
	conn.Close()
	if s.active.Load() != 0 {
		t.Fatalf("active = %d, want 0", s.active.Load())
	}
}

func TestNormalizeQUICSessions(t *testing.T) {
	for in, want := range map[int]int{
		0: DefaultQUICSessions, -1: DefaultQUICSessions,
		1: 1, 4: 4, 16: 16, 100: MaxQUICSessions,
	} {
		if got := normalizeQUICSessions(in); got != want {
			t.Fatalf("normalizeQUICSessions(%d) = %d, want %d", in, got, want)
		}
	}
	d := newDialer(protocol.Peer{}, config.TransportUDP, 1)
	defer d.Close()
	if len(d.slots) != 1 {
		t.Fatalf("slots = %d, want 1 (legacy single session)", len(d.slots))
	}
}
