package server

import "testing"

func TestSessionLimiterPerIP(t *testing.T) {
	l := newSessionLimiter()
	var releases []func()
	for i := 0; i < maxAuthSessionsPerIP; i++ {
		release, ok := l.acquire("1.2.3.4")
		if !ok {
			t.Fatalf("acquire %d unexpectedly rejected", i)
		}
		releases = append(releases, release)
	}
	if _, ok := l.acquire("1.2.3.4"); ok {
		t.Fatal("per-IP limit not enforced")
	}
	if _, ok := l.acquire("5.6.7.8"); !ok {
		t.Fatal("other IP should not be affected")
	}
	releases[0]()
	releases[0]() // 重复释放应无副作用
	if _, ok := l.acquire("1.2.3.4"); !ok {
		t.Fatal("slot should be freed after release")
	}
}
