package api

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

const eventHeartbeat = 25 * time.Second

// events streams the names of the topics that changed. The page refetches what it shows.
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	ch, cancel := s.Hub.Events.Subscribe(strings.Split(r.URL.Query().Get("topics"), ","))
	defer cancel()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	rc := http.NewResponseController(w)
	beat := time.NewTicker(eventHeartbeat)
	defer beat.Stop()

	line := ": ready\n\n"
	for {
		if _, err := fmt.Fprint(w, line); err != nil || rc.Flush() != nil {
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-beat.C:
			line = ": beat\n\n"
		case topic, open := <-ch:
			if !open {
				return
			}
			line = "data: " + topic + "\n\n"
		}
	}
}
