package cputime

import (
	"context"
	"errors"
	"runtime"
	"testing"
	"time"
)

func limited(t *testing.T, parent context.Context, limit time.Duration) *Context {
	t.Helper()
	runtime.LockOSThread()
	t.Cleanup(runtime.UnlockOSThread)
	c, ok := WithLimit(parent, limit)
	if !ok {
		t.Skip("thread CPU time is unavailable here")
	}
	t.Cleanup(c.Close)
	return c
}

func TestWaitingDoesNotUseTheBudget(t *testing.T) {
	c := limited(t, context.Background(), 50*time.Millisecond)
	time.Sleep(200 * time.Millisecond)
	if err := c.Err(); err != nil {
		t.Fatalf("a thread that only waited ran out of CPU budget: %v", err)
	}
}

func TestWorkUsesTheBudget(t *testing.T) {
	c := limited(t, context.Background(), 20*time.Millisecond)
	child, cancel := context.WithCancel(c)
	defer cancel()
	for end := time.Now().Add(30 * time.Second); c.Err() == nil; {
		if time.Now().After(end) {
			t.Fatal("the CPU budget never ended the context")
		}
	}
	if !errors.Is(c.Err(), context.DeadlineExceeded) || !c.Spent() {
		t.Fatalf("err = %v, spent = %v", c.Err(), c.Spent())
	}
	select {
	case <-child.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("a derived context did not end with the budget")
	}
}

func TestParentEndsTheContext(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	c := limited(t, parent, time.Hour)
	cancel()
	if !errors.Is(c.Err(), context.Canceled) || c.Spent() {
		t.Fatalf("err = %v, spent = %v", c.Err(), c.Spent())
	}
	<-c.Done()
}
