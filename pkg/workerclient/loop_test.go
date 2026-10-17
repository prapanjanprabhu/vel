package workerclient

import (
	"testing"
	"time"
)

func TestJitterStaysWithinTwentyPercent(t *testing.T) {
	base := time.Second
	seenLow, seenHigh := false, false
	for i := 0; i < 2000; i++ {
		j := jitter(base)
		if j < 800*time.Millisecond || j > 1200*time.Millisecond {
			t.Fatalf("jitter %v outside ±20%%", j)
		}
		seenLow = seenLow || j < 950*time.Millisecond
		seenHigh = seenHigh || j > 1050*time.Millisecond
	}
	if !seenLow || !seenHigh {
		t.Fatal("jitter shows no spread")
	}
	if jitter(0) != 0 {
		t.Fatal("zero duration must stay zero")
	}
}
