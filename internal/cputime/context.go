// Package cputime measures the CPU time of one OS thread and bounds work by it
package cputime

import (
	"context"
	"sync"
	"time"
)

// Context is a context that also ends once the thread it was made on has used its CPU budget.
//
// The budget is read when Err is called, not by a timer: work that polls Err stops, and Done closes
// at that poll. It therefore fits only work that stays on one goroutine locked to its thread
// (runtime.LockOSThread) and polls Err there. A context derived from it ends at the same poll.
type Context struct {
	context.Context
	start, limit time.Duration

	mu    sync.Mutex
	done  chan struct{}
	err   error
	spent bool
	stop  func() bool
}

// WithLimit returns a Context bounded by limit of the calling thread's CPU time and by parent. It
// reports false, with no context, where thread CPU time cannot be read. The caller must call Close.
func WithLimit(parent context.Context, limit time.Duration) (*Context, bool) {
	start, ok := Thread()
	if !ok {
		return nil, false
	}
	c := &Context{Context: parent, start: start, limit: limit, done: make(chan struct{})}
	stop := context.AfterFunc(parent, func() { c.end(parent.Err(), false) })
	c.mu.Lock()
	c.stop = stop
	c.mu.Unlock()
	return c, true
}

func (c *Context) end(err error, spent bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return
	}
	c.err, c.spent = err, spent
	close(c.done)
}

func (c *Context) ended() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// Done closes when parent ends, or at the first Err call after the CPU budget is used
func (c *Context) Done() <-chan struct{} { return c.done }

// Err is parent's error, or context.DeadlineExceeded once the CPU budget is used
func (c *Context) Err() error {
	if err := c.ended(); err != nil {
		return err
	}
	if err := c.Context.Err(); err != nil {
		c.end(err, false)
	} else if now, ok := Thread(); ok && now-c.start > c.limit {
		c.end(context.DeadlineExceeded, true)
	}
	return c.ended()
}

// Spent reports whether the CPU budget, not parent, ended the context
func (c *Context) Spent() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.spent
}

// Close releases the context's hold on parent and ends it
func (c *Context) Close() {
	c.mu.Lock()
	stop := c.stop
	c.mu.Unlock()
	stop()
	c.end(context.Canceled, false)
}
