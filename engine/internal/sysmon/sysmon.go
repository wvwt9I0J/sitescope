package sysmon

import (
	"context"
	"fmt"
	"runtime"
	"sync"
	"time"

	"sitescope/internal/config"
	"sitescope/internal/events"
	"sitescope/internal/model"
)

// Monitor collects low-overhead host CPU/RAM/thermal metrics and enforces ResourceGuard limits.
type Monitor struct {
	cfg            config.ResourceGuardConfig
	mu             sync.Mutex
	lastSample     model.SystemMetrics
	guardCount     int
	lastTempRead   time.Time
	cachedTempC    float64
	cachedTempOK   bool
	cachedTempText string
}

func NewMonitor(cfg config.ResourceGuardConfig) *Monitor {
	if cfg.MaxGoroutineProcs > 0 {
		runtime.GOMAXPROCS(cfg.MaxGoroutineProcs)
	}
	return &Monitor{
		cfg:            cfg,
		cachedTempText: "Sensör sorgulanıyor...",
	}
}

// Snapshot reads current CPU, RAM, and cached thermal telemetry.
func (m *Monitor) Snapshot() model.SystemMetrics {
	cpuPct := sampleCPUPercent()
	usedPct, usedMB, totalMB := sampleMemory()
	tempC, tempOK, tempText := m.sampleTemperatureCached()

	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastSample = model.SystemMetrics{
		CPUPercent:      round1(cpuPct),
		RAMUsedPercent:  round1(usedPct),
		RAMUsedMB:       usedMB,
		RAMTotalMB:      totalMB,
		TempCelsius:     round1(tempC),
		TempAvailable:   tempOK,
		TempStatus:      tempText,
		GuardTriggered:  m.guardCount,
		MaxProcsApplied: runtime.GOMAXPROCS(0),
	}
	return m.lastSample
}

func (m *Monitor) sampleTemperatureCached() (float64, bool, string) {
	m.mu.Lock()
	if !m.lastTempRead.IsZero() && time.Since(m.lastTempRead) < 12*time.Second {
		c, ok, txt := m.cachedTempC, m.cachedTempOK, m.cachedTempText
		m.mu.Unlock()
		return c, ok, txt
	}
	m.mu.Unlock()

	c, ok, txt := readThermalCelsius()

	m.mu.Lock()
	m.lastTempRead = time.Now()
	m.cachedTempC = c
	m.cachedTempOK = ok
	m.cachedTempText = txt
	m.mu.Unlock()
	return c, ok, txt
}

// CheckAndThrottle pauses briefly if host CPU or RAM exceeds safe limits so hardware stays cool.
func (m *Monitor) CheckAndThrottle(ctx context.Context, emit *events.Emitter) model.SystemMetrics {
	snap := m.Snapshot()
	if snap.CPUPercent <= m.cfg.MaxCPUPercent && snap.RAMUsedPercent <= m.cfg.MaxRAMPercent {
		return snap
	}

	m.mu.Lock()
	m.guardCount++
	snap.GuardTriggered = m.guardCount
	m.mu.Unlock()

	if emit != nil {
		emit.Emit(events.Event{
			Type:   "guard",
			Module: "sysmon",
			Level:  "warn",
			Message: fmt.Sprintf(
				"Donanım koruması devrede: CPU %.1f%% / RAM %.1f%% (limit: %.0f%%/%.0f%%). %dms bekleniyor...",
				snap.CPUPercent, snap.RAMUsedPercent, m.cfg.MaxCPUPercent, m.cfg.MaxRAMPercent, m.cfg.ThrottlePauseMs,
			),
			Data: snap,
		})
	}

	timer := time.NewTimer(time.Duration(m.cfg.ThrottlePauseMs) * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
	return m.Snapshot()
}

func round1(v float64) float64 {
	return float64(int(v*10+0.5)) / 10
}
