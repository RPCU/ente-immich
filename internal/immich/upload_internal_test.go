package immich

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

// A trickle is dropped once the first minute is over: it can't hold one of
// the few upload slots for the gateway's whole hour.
func TestIdleReaderDropsTrickles(t *testing.T) {
	fast := &idleReader{r: bytes.NewReader(make([]byte, 100)), start: time.Now().Add(-2 * time.Minute), n: 10 << 20}
	if _, err := fast.Read(make([]byte, 10)); err != nil {
		t.Errorf("fast upload dropped: %v", err)
	}
	slow := &idleReader{r: bytes.NewReader(make([]byte, 100)), start: time.Now().Add(-2 * time.Minute), n: 1 << 20}
	if _, err := slow.Read(make([]byte, 10)); !errors.Is(err, errTooSlow) {
		t.Errorf("trickle kept: %v", err)
	}
	fresh := &idleReader{r: bytes.NewReader(make([]byte, 100))}
	if _, err := fresh.Read(make([]byte, 10)); err != nil {
		t.Errorf("first minute: %v", err)
	}
}
