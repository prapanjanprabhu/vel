package ratelimit

import (
	"fmt"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

func newTest(rate, burst float64, max int) (*Limiter, *clock) {
	c := &clock{t: time.Unix(1_700_000_000, 0)}
	l := New(rate, burst, max)
	l.now = c.now
	return l, c
}

func TestBurstThenRefill(t *testing.T) {
	l, c := newTest(1, 3, 100)
	for i := 0; i < 3; i++ {
		if ok, _ := l.Allow("ip"); !ok {
			t.Fatalf("burst request %d denied", i)
		}
	}
	ok, wait := l.Allow("ip")
	if ok || wait <= 0 || wait > time.Second {
		t.Fatalf("4th request: ok=%v wait=%v", ok, wait)
	}
	c.advance(1100 * time.Millisecond)
	if ok, _ := l.Allow("ip"); !ok {
		t.Fatal("token should have refilled")
	}
	if ok, _ := l.Allow("ip"); ok {
		t.Fatal("only one token should have refilled")
	}
}

func TestKeysAreIndependent(t *testing.T) {
	l, _ := newTest(0.001, 1, 100)
	if ok, _ := l.Allow("a"); !ok {
		t.Fatal("a denied")
	}
	if ok, _ := l.Allow("a"); ok {
		t.Fatal("a should be exhausted")
	}
	if ok, _ := l.Allow("b"); !ok {
		t.Fatal("b must not be affected by a")
	}
}

func TestBurstIsCapped(t *testing.T) {
	l, c := newTest(10, 2, 100)
	l.Allow("k")
	c.advance(time.Hour)
	allowed := 0
	for i := 0; i < 10; i++ {
		if ok, _ := l.Allow("k"); ok {
			allowed++
		}
	}
	if allowed != 2 {
		t.Fatalf("after a long idle only the burst (2) is allowed, got %d", allowed)
	}
}

func TestKeySpaceIsCappedAndFailsClosed(t *testing.T) {
	l, c := newTest(0.001, 1, 5)
	for i := 0; i < 5; i++ {
		if ok, _ := l.Allow(fmt.Sprint("k", i)); !ok {
			t.Fatal("initial keys must be allowed")
		}
	}
	// All five are exhausted (not refilled), so none can be evicted: a new key is denied.
	if ok, _ := l.Allow("newcomer"); ok {
		t.Fatal("new key admitted past the cap")
	}
	if l.Len() > 5 {
		t.Fatalf("memory cap exceeded: %d", l.Len())
	}
	// After a long time the stale entries refill and are evicted, making room.
	c.advance(24 * time.Hour)
	if ok, _ := l.Allow("newcomer"); !ok {
		t.Fatal("stale entries should be evicted to admit a new key")
	}
}
