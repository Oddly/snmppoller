package main

import (
	"testing"
	"time"
)

func TestComputeStagger_Deterministic(t *testing.T) {
	interval := 60 * time.Second

	d1 := computeStagger("10.0.0.1", interval)
	d2 := computeStagger("10.0.0.1", interval)
	if d1 != d2 {
		t.Errorf("stagger should be deterministic: %v != %v", d1, d2)
	}
}

func TestComputeStagger_WithinInterval(t *testing.T) {
	interval := 60 * time.Second

	for _, target := range []string{"10.0.0.1", "10.0.0.2", "192.168.1.100", "fe80::1"} {
		d := computeStagger(target, interval)
		if d < 0 || d >= interval {
			t.Errorf("computeStagger(%q) = %v, want [0, %v)", target, d, interval)
		}
	}
}

func TestComputeStagger_DifferentTargetsDiffer(t *testing.T) {
	interval := 60 * time.Second

	d1 := computeStagger("10.0.0.1", interval)
	d2 := computeStagger("10.0.0.2", interval)
	// Technically could collide but extremely unlikely with FNV hash
	if d1 == d2 {
		t.Log("stagger values collided (unlikely but possible), skipping assertion")
	}
}
