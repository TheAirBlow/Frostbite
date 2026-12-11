package hub

import "sync"

// Topics a panel page can follow.
const (
	TopicNodes = "nodes" // daemon links, health and certificates
	TopicUsage = "usage" // traffic and who is online
	TopicData  = "data"  // something was changed through the api
)

// Events fans change notices out to open panel pages.
type Events struct {
	mu     sync.Mutex
	subs   map[chan string]map[string]bool
	closed bool
}

// Subscribe delivers the named topics until cancel is called or the bus is closed.
func (e *Events) Subscribe(topics []string) (ch <-chan string, cancel func()) {
	c := make(chan string, 16)
	want := make(map[string]bool, len(topics))
	for _, t := range topics {
		want[t] = true
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		close(c)
		return c, func() {}
	}
	if e.subs == nil {
		e.subs = map[chan string]map[string]bool{}
	}
	e.subs[c] = want
	return c, func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		delete(e.subs, c)
	}
}

// Publish never blocks: a subscriber that is behind already has a refresh coming.
func (e *Events) Publish(topic string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for c, want := range e.subs {
		if !want[topic] {
			continue
		}
		select {
		case c <- topic:
		default:
		}
	}
}

// Close ends every subscription.
func (e *Events) Close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.closed = true
	for c := range e.subs {
		close(c)
		delete(e.subs, c)
	}
}
