package stream

import (
	"context"
	"testing"
)

func TestSlowConsumerIsClosedWithoutBlockingPublishers(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c := &client{ctx: ctx, cancel: cancel, send: make(chan outbound, sendBuffer)}
	for range sendBuffer {
		if !c.enqueue(outbound{body: "pending"}) {
			t.Fatal("queue closed before reaching its limit")
		}
	}
	if c.enqueue(outbound{body: "overflow"}) || ctx.Err() == nil {
		t.Fatal("slow client was not disconnected on overflow")
	}
}
