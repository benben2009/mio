package config

import "testing"

func TestParsePortRange(t *testing.T) {
	if r, err := ParsePortRange(""); err != nil || !r.Empty() {
		t.Fatalf("empty: %v %v", r, err)
	}
	r, err := ParsePortRange("61443-61542")
	if err != nil || r.Lo != 61443 || r.Hi != 61542 || r.Size() != 100 {
		t.Fatalf("valid: %+v %v", r, err)
	}
	if ports := r.Ports(); len(ports) != 100 || ports[0] != 61443 || ports[99] != 61542 {
		t.Fatalf("ports: %v", ports[:3])
	}
	for _, bad := range []string{"61443", "61542-61443", "0-100", "65000-66000", "1-257", "a-b", "61443-"} {
		if _, err := ParsePortRange(bad); err == nil {
			t.Errorf("ParsePortRange(%q) should fail", bad)
		}
	}
	// 上限边界：256 个端口合法。
	if _, err := ParsePortRange("61000-61255"); err != nil {
		t.Errorf("256 ports should pass: %v", err)
	}
}

func TestInboundQUICPorts(t *testing.T) {
	if got := (Inbound{ListenPort: 443}).QUICPorts(); len(got) != 1 || got[0] != 443 {
		t.Fatalf("no range: %v", got)
	}
	got := (Inbound{ListenPort: 61443, ListenPortRange: "61443-61445"}).QUICPorts()
	if len(got) != 3 || got[2] != 61445 {
		t.Fatalf("range: %v", got)
	}
}
