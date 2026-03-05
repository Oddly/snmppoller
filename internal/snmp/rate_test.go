package snmp

import (
	"math"
	"testing"
	"time"

	"go.uber.org/zap"
)

func testLogger() *zap.Logger {
	logger, _ := zap.NewDevelopment()
	return logger
}

func TestComputeRate_SuppressFirstValue(t *testing.T) {
	rc := NewRateCalculator(true, testLogger())
	_, valid := rc.ComputeRate("test", 1000, time.Now(), 100, 0, 0)
	if valid {
		t.Fatal("expected first value to be suppressed")
	}
}

func TestComputeRate_NormalRate(t *testing.T) {
	rc := NewRateCalculator(true, testLogger())

	t0 := time.Now()
	rc.ComputeRate("test", 1000, t0, 100, 0, 0) // first value suppressed

	t1 := t0.Add(60 * time.Second)
	rate, valid := rc.ComputeRate("test", 7000, t1, 6100, 0, 0)
	if !valid {
		t.Fatal("expected valid rate")
	}
	// delta = 6000, timeDelta = 60s → rate = 100/s
	expected := 6000.0 / 60.0
	if rate != expected {
		t.Fatalf("expected rate %f, got %f", expected, rate)
	}
}

func TestComputeRate_RebootDetection(t *testing.T) {
	rc := NewRateCalculator(true, testLogger())

	t0 := time.Now()
	rc.ComputeRate("test", 1000, t0, 500000, 0, 0) // store with high uptime

	t1 := t0.Add(60 * time.Second)
	_, valid := rc.ComputeRate("test", 2000, t1, 100, 0, 0) // sysUpTime decreased → reboot
	if valid {
		t.Fatal("expected rate to be discarded on reboot")
	}
}

func TestComputeRate_CounterDiscontinuity(t *testing.T) {
	rc := NewRateCalculator(true, testLogger())

	t0 := time.Now()
	rc.ComputeRate("test", 1000, t0, 100, 50, 0) // store with discontTime=50

	t1 := t0.Add(60 * time.Second)
	_, valid := rc.ComputeRate("test", 2000, t1, 6100, 60, 0) // discontTime changed → discard
	if valid {
		t.Fatal("expected rate to be discarded on counter discontinuity")
	}
}

func TestComputeRate_SanityClamp(t *testing.T) {
	rc := NewRateCalculator(true, testLogger())

	t0 := time.Now()
	rc.ComputeRate("test", 0, t0, 100, 0, 0)

	t1 := t0.Add(1 * time.Second)
	maxRate := 100.0
	_, valid := rc.ComputeRate("test", 200, t1, 200, 0, maxRate) // rate=200, max=100
	if valid {
		t.Fatal("expected rate to be clamped")
	}
}

func TestComputeRate_SysUpTimeWrap(t *testing.T) {
	// sysUpTime near 497-day wrap boundary should NOT be treated as reboot
	rc := NewRateCalculator(true, testLogger())

	nearMax := uint32(4294967295 - 10000) // near wrap boundary
	t0 := time.Now()
	rc.ComputeRate("test", 1000, t0, nearMax, 0, 0)

	t1 := t0.Add(60 * time.Second)
	rate, valid := rc.ComputeRate("test", 7000, t1, 100, 0, 0) // sysUpTime wrapped
	if !valid {
		t.Fatal("expected valid rate (sysUpTime wrap, not reboot)")
	}
	expected := 6000.0 / 60.0
	if rate != expected {
		t.Fatalf("expected rate %f, got %f", expected, rate)
	}
}

func TestComputeRate_32BitCounterWrap(t *testing.T) {
	rc := NewRateCalculator(true, testLogger())

	t0 := time.Now()
	// Counter near max uint32
	prevVal := uint64(math.MaxUint32 - 1000)
	rc.ComputeRateWith("test", prevVal, t0, 100, 0, 0, Counter32)

	t1 := t0.Add(60 * time.Second)
	// Counter wrapped around: was near max, now at 500
	currVal := uint64(500)
	rate, valid := rc.ComputeRateWith("test", currVal, t1, 6100, 0, 0, Counter32)
	if !valid {
		t.Fatal("expected valid rate on 32-bit counter wrap")
	}
	// delta = (MaxUint32 - prevVal) + currVal + 1 = 1000 + 500 + 1 = 1501
	expected := 1501.0 / 60.0
	if rate != expected {
		t.Fatalf("expected rate %f, got %f", expected, rate)
	}
}

func TestComputeRate_64BitCounterWrap(t *testing.T) {
	rc := NewRateCalculator(true, testLogger())

	t0 := time.Now()
	prevVal := uint64(math.MaxUint64 - 1000)
	rc.ComputeRateWith("test", prevVal, t0, 100, 0, 0, Counter64)

	t1 := t0.Add(60 * time.Second)
	currVal := uint64(500)
	rate, valid := rc.ComputeRateWith("test", currVal, t1, 6100, 0, 0, Counter64)
	if !valid {
		t.Fatal("expected valid rate on 64-bit counter wrap")
	}
	expected := 1501.0 / 60.0
	if rate != expected {
		t.Fatalf("expected rate %f, got %f", expected, rate)
	}
}

func TestComputeRate_WrapWithSanityClamp(t *testing.T) {
	// A bogus wrap that produces an unreasonable rate should be clamped.
	rc := NewRateCalculator(true, testLogger())

	t0 := time.Now()
	// 64-bit counter that just decreased (not a real wrap), e.g. device reset a single counter.
	rc.ComputeRateWith("test", 1_000_000, t0, 100, 0, 0, Counter64)

	t1 := t0.Add(60 * time.Second)
	// Value drops to 500 — "wrap" would produce a massive delta. Sanity clamp catches it.
	maxRate := 1e9 // 1 Gbps
	_, valid := rc.ComputeRateWith("test", 500, t1, 6100, 0, maxRate, Counter64)
	if valid {
		t.Fatal("expected bogus 64-bit wrap to be clamped by maxRate")
	}
}

func TestComputeRate_CounterDecrease_NoWidth(t *testing.T) {
	// With counterWidth=0, decreases should be discarded (no wrap correction)
	rc := NewRateCalculator(true, testLogger())

	t0 := time.Now()
	rc.ComputeRateWith("test", 5000, t0, 100, 0, 0, 0)

	t1 := t0.Add(60 * time.Second)
	_, valid := rc.ComputeRateWith("test", 3000, t1, 6100, 0, 0, 0)
	if valid {
		t.Fatal("expected rate to be discarded when counter decreases with no width")
	}
}

func TestComputeRate_BackwardCompat(t *testing.T) {
	// ComputeRate (no width arg) should default to Counter64 and handle wraps.
	rc := NewRateCalculator(true, testLogger())

	t0 := time.Now()
	rc.ComputeRate("test", 1000, t0, 100, 0, 0)

	t1 := t0.Add(60 * time.Second)
	// Normal increase — should work exactly as before.
	rate, valid := rc.ComputeRate("test", 7000, t1, 6100, 0, 0)
	if !valid {
		t.Fatal("expected valid rate")
	}
	expected := 6000.0 / 60.0
	if rate != expected {
		t.Fatalf("expected rate %f, got %f", expected, rate)
	}
}
