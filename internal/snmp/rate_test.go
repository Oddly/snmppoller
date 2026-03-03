package snmp

import (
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

func TestComputeRate_CounterDecrease(t *testing.T) {
	rc := NewRateCalculator(true, testLogger())

	t0 := time.Now()
	rc.ComputeRate("test", 5000, t0, 100, 0, 0)

	t1 := t0.Add(60 * time.Second)
	_, valid := rc.ComputeRate("test", 3000, t1, 6100, 0, 0) // value decreased
	if valid {
		t.Fatal("expected rate to be discarded when counter decreases")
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
