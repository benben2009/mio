package protocol

import "crypto/ecdh"

// Peer 是客户端连接 mio 服务端所需的参数。
type Peer struct {
	Server     string // mio 服务端地址
	ServerPort int    // mio 服务端端口（TCP 与该端口相同）
	// QUICPortLo/QUICPortHi 为 QUIC 端口跳跃闭区间，0 表示不用跳跃、
	// QUIC 也走 ServerPort。TCP 始终走 ServerPort。
	QUICPortLo int
	QUICPortHi int
	Dest       string          // 伪装站域名，用作 TLS 的 SNI，需与服务端的 dest 一致
	PublicKey  *ecdh.PublicKey // 服务端公钥，见 ParsePublicKey
}
