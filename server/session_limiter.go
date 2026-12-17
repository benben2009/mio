package server

import (
	"net"
	"sync"
)

const (
	// maxAuthSessions 是全局已认证会话上限（TCP+QUIC 合计），防止凭据泄露后被开爆 fd/内存。
	maxAuthSessions = 256
	// maxAuthSessionsPerIP 是单 IP 已认证会话上限，正常客户端连接池远低于此。
	maxAuthSessionsPerIP = 16
)

// sessionLimiter 统计已认证会话数，超限时拒绝新会话。
type sessionLimiter struct {
	mu    sync.Mutex
	total int
	perIP map[string]int
}

func newSessionLimiter() *sessionLimiter {
	return &sessionLimiter{perIP: make(map[string]int)}
}

// acquire 在认证成功后调用；成功返回释放函数（会话结束时调用，可重复调用），超限返回 ok=false。
func (l *sessionLimiter) acquire(ip string) (release func(), ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total >= maxAuthSessions || l.perIP[ip] >= maxAuthSessionsPerIP {
		return nil, false
	}
	l.total++
	l.perIP[ip]++
	return sync.OnceFunc(func() {
		l.mu.Lock()
		l.total--
		if l.perIP[ip]--; l.perIP[ip] <= 0 {
			delete(l.perIP, ip)
		}
		l.mu.Unlock()
	}), true
}

// remoteIP 提取远端 IP 字符串（去端口），解析失败时用完整地址。
func remoteIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	if host, _, err := net.SplitHostPort(addr.String()); err == nil {
		return host
	}
	return addr.String()
}
