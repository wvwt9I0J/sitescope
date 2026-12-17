package events

import (
	"encoding/json"
	"io"
	"sync"
	"time"
)

// Event represents a single line in the NDJSON stream sent to the desktop UI or CLI.
type Event struct {
	Timestamp string `json:"timestamp"`
	Type      string `json:"type"`   // log | progress | telemetry | guard | report_ready | error
	Module    string `json:"module"` // engine | scraper | audit | secretscan | sysmon | reporter
	Level     string `json:"level"`  // info | warn | error | ok
	Message   string `json:"message"`
	Data      any    `json:"data,omitempty"`
}

// Emitter safely writes newline-delimited JSON events.
type Emitter struct {
	mu     sync.Mutex
	writer io.Writer
	jsonOn bool
}

func NewEmitter(w io.Writer, jsonStream bool) *Emitter {
	return &Emitter{
		writer: w,
		jsonOn: jsonStream,
	}
}

func (e *Emitter) Emit(ev Event) {
	if e == nil || e.writer == nil {
		return
	}
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().Format("15:04:05")
	}
	if ev.Level == "" {
		ev.Level = "info"
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	if e.jsonOn {
		b, err := json.Marshal(ev)
		if err != nil {
			return
		}
		_, _ = e.writer.Write(append(b, '\n'))
		return
	}

	line := "[" + ev.Timestamp + "] [" + ev.Module + "/" + ev.Level + "] " + ev.Message + "\n"
	_, _ = e.writer.Write([]byte(line))
}

func (e *Emitter) Log(module, level, msg string) {
	e.Emit(Event{
		Type:    "log",
		Module:  module,
		Level:   level,
		Message: msg,
	})
}

func (e *Emitter) Progress(module string, percent int, msg string) {
	e.Emit(Event{
		Type:    "progress",
		Module:  module,
		Level:   "info",
		Message: msg,
		Data:    map[string]any{"percent": percent},
	})
}
