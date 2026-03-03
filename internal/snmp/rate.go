package snmp

import (
	"time"

	"go.uber.org/zap"
)

// CounterState holds the previous poll's value for delta/rate computation.
type CounterState struct {
	Value                      uint64
	Timestamp                  time.Time
	SysUpTime                  uint32
	IfCounterDiscontinuityTime uint32
}

// RateCalculator computes rates from counter deltas.
type RateCalculator struct {
	state             map[string]*CounterState // key: "oid.index"
	suppressFirstValue bool
	logger            *zap.Logger
}

func NewRateCalculator(suppressFirstValue bool, logger *zap.Logger) *RateCalculator {
	return &RateCalculator{
		state:             make(map[string]*CounterState),
		suppressFirstValue: suppressFirstValue,
		logger:            logger,
	}
}

// ComputeRate calculates the rate for a counter value.
// Returns (rate, valid). If valid is false, the rate should be discarded.
//
// maxRate is the sanity clamp (e.g. ifHighSpeed-derived ceiling). Pass 0 to skip.
func (r *RateCalculator) ComputeRate(
	key string,
	currentValue uint64,
	currentTime time.Time,
	sysUpTime uint32,
	ifDiscontTime uint32,
	maxRate float64,
) (float64, bool) {
	prev, exists := r.state[key]

	// Always update state
	r.state[key] = &CounterState{
		Value:                      currentValue,
		Timestamp:                  currentTime,
		SysUpTime:                  sysUpTime,
		IfCounterDiscontinuityTime: ifDiscontTime,
	}

	if !exists {
		if r.suppressFirstValue {
			r.logger.Debug("suppress_first_value", zap.String("key", key))
		}
		return 0, false
	}

	// Reboot detection: sysUpTime decreased (with 497-day wrap consideration).
	// sysUpTime is in hundredths of a second. 497 days ≈ 4294967295 centiseconds.
	// If current < previous and the difference is large, it's a reboot, not a wrap.
	if sysUpTime < prev.SysUpTime {
		// Check if this could be a 497-day wrap: previous value near max (within 5 min of wrap)
		wrapThreshold := uint32(4294967295 - 30000) // 5 minutes before wrap
		if prev.SysUpTime < wrapThreshold {
			// Not near wrap boundary — this is a reboot
			r.logger.Info("sysUpTime decreased (reboot detected), discarding",
				zap.String("key", key),
				zap.Uint32("prev_uptime", prev.SysUpTime),
				zap.Uint32("curr_uptime", sysUpTime),
			)
			return 0, false
		}
		// Near wrap boundary — allow it, not a reboot
	}

	// ifCounterDiscontinuityTime changed — counter was reset
	if ifDiscontTime != prev.IfCounterDiscontinuityTime {
		r.logger.Info("ifCounterDiscontinuityTime changed, discarding",
			zap.String("key", key),
			zap.Uint32("prev", prev.IfCounterDiscontinuityTime),
			zap.Uint32("curr", ifDiscontTime),
		)
		return 0, false
	}

	// Counter went backwards — no wrap correction, just discard
	if currentValue < prev.Value {
		r.logger.Info("counter decreased, discarding (no wrap correction)",
			zap.String("key", key),
			zap.Uint64("prev", prev.Value),
			zap.Uint64("curr", currentValue),
		)
		return 0, false
	}

	timeDelta := currentTime.Sub(prev.Timestamp).Seconds()
	if timeDelta <= 0 {
		return 0, false
	}

	delta := currentValue - prev.Value
	rate := float64(delta) / timeDelta

	// Sanity clamp
	if maxRate > 0 && rate > maxRate {
		r.logger.Warn("rate exceeds maximum, discarding",
			zap.String("key", key),
			zap.Float64("rate", rate),
			zap.Float64("max_rate", maxRate),
		)
		return 0, false
	}

	return rate, true
}

// Reset clears all counter state.
func (r *RateCalculator) Reset() {
	r.state = make(map[string]*CounterState)
}
