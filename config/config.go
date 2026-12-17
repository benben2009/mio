// Package config 读取并校验 MIO 客户端和服务端的 TOML 配置。
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/orgmio/mio/protocol"
)

type Config struct {
	Log       Log       `toml:"log"`
	Outbounds *Outbound `toml:"outbounds"`
	Inbounds  *Inbound  `toml:"inbounds"`
}

// Transport 指定 mio 客户端与服务端之间使用的传输。零值表示自动选路。
type Transport string

const (
	TransportAuto Transport = ""
	TransportTCP  Transport = "tcp"
	TransportUDP  Transport = "udp"
)

func (t *Transport) normalize(section string) error {
	switch *t {
	case "auto":
		*t = TransportAuto
	case TransportAuto, TransportTCP, TransportUDP:
	default:
		return fmt.Errorf("invalid [%s].transport %q (want auto, tcp or udp)", section, *t)
	}
	return nil
}

// Inbound 是服务端入站：监听地址与伪装站。
type Inbound struct {
	Listen     string `toml:"listen"`
	ListenPort int    `toml:"listen_port"`
	// ListenPortRange 选填，如 "61443-61542"：UDP/QUIC 在范围内每端口监听
	// （端口跳跃，绕开按目的端口限速），TCP 仍只听 ListenPort。
	ListenPortRange string    `toml:"listen_port_range"`
	Dest            string    `toml:"dest"`
	DestPort        int       `toml:"dest_port"` // 选填，0 表示与 ListenPort 相同
	PrivateKey      string    `toml:"private_key"`
	Transport       Transport `toml:"transport"`
}

type Log struct {
	Enable    bool   `toml:"enable"`
	Level     string `toml:"level"`
	Output    string `toml:"output"`
	Timestamp bool   `toml:"timestamp"`
}

// Outbound 是客户端出站：本地 SOCKS5 监听、mio 服务端地址与伪装站。
type Outbound struct {
	SocksListen     string `toml:"socks_listen"`
	SocksListenPort int    `toml:"socks_listen_port"`
	Socks5UDP       bool   `toml:"socks5_udp"`
	Server          string `toml:"server"`
	ServerPort      int    `toml:"server_port"`
	// ServerPortRange 选填，如 "61443-61542"：QUIC 会话池每条会话随机选
	// 范围内不同目的端口建连、重建换新端口；TCP 仍用 ServerPort。
	ServerPortRange string    `toml:"server_port_range"`
	Dest            string    `toml:"dest"`
	PublicKey       string    `toml:"public_key"`
	Transport       Transport `toml:"transport"`
	// QUICSessions 是 QUIC 会话池大小，0 表示默认 4，1 为单会话旧行为。
	QUICSessions int `toml:"quic_sessions"`
}

func Load(path string) (Config, error) {
	file, err := os.Open(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config at %s: %w", path, err)
	}
	defer file.Close()

	cfg := Config{Log: Log{Enable: true, Level: "info"}}
	if err := toml.NewDecoder(file).DisallowUnknownFields().Decode(&cfg); err != nil {
		var strict *toml.StrictMissingError
		if errors.As(err, &strict) {
			// TOML 的上下文摘录可能包含相邻的密钥，只报告字段位置和名称。
			var fields []error
			for _, field := range strict.Errors {
				line, column := field.Position()
				fields = append(fields, fmt.Errorf("%s:%d:%d: unknown field %q", path, line, column, strings.Join(field.Key(), ".")))
			}
			return Config{}, errors.Join(fields...)
		}
		return Config{}, fmt.Errorf("decode config at %s: %w", path, err)
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}

	return cfg, nil
}

func (l Log) SlogLevel() (slog.Level, error) {
	var level slog.Level
	if err := level.UnmarshalText([]byte(l.Level)); err != nil {
		return 0, fmt.Errorf("invalid [log].level %q: %w", l.Level, err)
	}
	return level, nil
}

// HasServer 表示配置了 [inbounds]，需要启动服务端。
func (cfg Config) HasServer() bool { return cfg.Inbounds != nil }

// HasClient 表示配置了 [outbounds]，需要启动客户端。
func (cfg Config) HasClient() bool { return cfg.Outbounds != nil }

func validPort(port int) bool { return port >= 1 && port <= 65535 }

// MaxPortRangeSize 是端口跳跃范围的端口数上限，防止误配耗尽 fd。
const MaxPortRangeSize = 256

// PortRange 是闭区间端口范围 [Lo, Hi]。
type PortRange struct{ Lo, Hi int }

// ParsePortRange 解析 "61443-61542" 形式的端口范围；空串返回零值与 nil。
func ParsePortRange(s string) (PortRange, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return PortRange{}, nil
	}
	loStr, hiStr, ok := strings.Cut(s, "-")
	if !ok {
		return PortRange{}, fmt.Errorf("port range %q must look like \"61443-61542\"", s)
	}
	lo, errLo := strconv.Atoi(strings.TrimSpace(loStr))
	hi, errHi := strconv.Atoi(strings.TrimSpace(hiStr))
	if errLo != nil || errHi != nil || !validPort(lo) || !validPort(hi) {
		return PortRange{}, fmt.Errorf("port range %q: ports must be between 1 and 65535", s)
	}
	if lo > hi {
		return PortRange{}, fmt.Errorf("port range %q: start must not exceed end", s)
	}
	if hi-lo+1 > MaxPortRangeSize {
		return PortRange{}, fmt.Errorf("port range %q: at most %d ports", s, MaxPortRangeSize)
	}
	return PortRange{Lo: lo, Hi: hi}, nil
}

// Empty 表示未配置范围。
func (r PortRange) Empty() bool { return r.Lo == 0 }

// Size 返回范围内端口数。
func (r PortRange) Size() int {
	if r.Empty() {
		return 0
	}
	return r.Hi - r.Lo + 1
}

// Ports 返回范围内全部端口（升序）。
func (r PortRange) Ports() []int {
	ports := make([]int, 0, r.Size())
	for p := r.Lo; p <= r.Hi && !r.Empty(); p++ {
		ports = append(ports, p)
	}
	return ports
}

// QUICPorts 返回服务端 UDP/QUIC 应监听的端口：配了范围用范围，否则只有 ListenPort。
func (in Inbound) QUICPorts() []int {
	if r, err := ParsePortRange(in.ListenPortRange); err == nil && !r.Empty() {
		return r.Ports()
	}
	return []int{in.ListenPort}
}

// Validate 检查配置：[inbounds] 和 [outbounds] 至少要有一个，两个都有则同时启动服务端和客户端。
func (cfg *Config) Validate() error {
	if _, err := cfg.Log.SlogLevel(); err != nil {
		return err
	}
	if !cfg.HasServer() && !cfg.HasClient() {
		return errors.New("configuration must set [outbounds] (client), [inbounds] (server), or both")
	}
	if cfg.HasServer() {
		if err := cfg.validateServer(); err != nil {
			return err
		}
	}
	if cfg.HasClient() {
		return cfg.validateClient()
	}
	return nil
}

func (cfg *Config) validateClient() error {
	out := cfg.Outbounds
	if err := out.Transport.normalize("outbounds"); err != nil {
		return err
	}
	out.SocksListen = strings.TrimSpace(out.SocksListen)
	if out.SocksListen == "" {
		return errors.New("configuration must set [outbounds].socks_listen")
	}
	if !validPort(out.SocksListenPort) {
		return errors.New("[outbounds].socks_listen_port must be between 1 and 65535")
	}
	out.Server = strings.TrimSpace(out.Server)
	out.Dest = strings.TrimSpace(out.Dest)
	if out.Server == "" {
		return errors.New("configuration must set [outbounds].server")
	}
	if !validPort(out.ServerPort) {
		return errors.New("[outbounds].server_port must be between 1 and 65535")
	}
	if out.Dest == "" {
		return errors.New("configuration must set [outbounds].dest")
	}
	if out.PublicKey == "" {
		return errors.New("configuration must set [outbounds].public_key (run `mio keygen`)")
	}
	if _, err := protocol.ParsePublicKey(out.PublicKey); err != nil {
		return fmt.Errorf("[outbounds].public_key: %w", err)
	}
	if _, err := ParsePortRange(out.ServerPortRange); err != nil {
		return fmt.Errorf("[outbounds].server_port_range: %w", err)
	}
	if out.QUICSessions < 0 || out.QUICSessions > 16 {
		return errors.New("[outbounds].quic_sessions must be between 0 (default 4) and 16")
	}
	return nil
}

func (cfg *Config) validateServer() error {
	in := cfg.Inbounds
	if err := in.Transport.normalize("inbounds"); err != nil {
		return err
	}
	in.Listen = strings.TrimSpace(in.Listen)
	in.Dest = strings.TrimSpace(in.Dest)
	if in.Listen == "" {
		return errors.New("configuration must set [inbounds].listen")
	}
	if !validPort(in.ListenPort) {
		return errors.New("[inbounds].listen_port must be between 1 and 65535")
	}
	if in.Dest == "" {
		return errors.New("configuration must set [inbounds].dest")
	}
	if in.DestPort != 0 && !validPort(in.DestPort) {
		return errors.New("[inbounds].dest_port must be between 1 and 65535 (or omitted to use listen_port)")
	}
	if _, err := ParsePortRange(in.ListenPortRange); err != nil {
		return fmt.Errorf("[inbounds].listen_port_range: %w", err)
	}
	if in.PrivateKey == "" {
		return errors.New("configuration must set [inbounds].private_key (run `mio keygen`)")
	}
	if _, err := protocol.ParsePrivateKey(in.PrivateKey); err != nil {
		return fmt.Errorf("[inbounds].private_key: %w", err)
	}
	return nil
}
