package db

import (
	"errors"
	"testing"
	"time"
)

func TestTaskRunWindowOpen(t *testing.T) {
	tests := []struct {
		name       string
		start, end int
		hour, min  int
		want       bool
	}{
		{name: "day before", start: 8 * 60, end: 18 * 60, hour: 7, min: 59, want: false},
		{name: "day start inclusive", start: 8 * 60, end: 18 * 60, hour: 8, want: true},
		{name: "day end exclusive", start: 8 * 60, end: 18 * 60, hour: 18, want: false},
		{name: "overnight evening", start: 22 * 60, end: 6 * 60, hour: 23, want: true},
		{name: "overnight morning", start: 22 * 60, end: 6 * 60, hour: 5, min: 59, want: true},
		{name: "overnight daytime", start: 22 * 60, end: 6 * 60, hour: 12, want: false},
	}
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			now := time.Date(2026, 10, 22, tt.hour, tt.min, 0, 0, loc)
			got, err := TaskRunWindowOpen(true, tt.start, tt.end, "Asia/Shanghai", now)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Fatalf("open=%v want %v", got, tt.want)
			}
		})
	}
}

func TestNormalizeTaskRunWindow(t *testing.T) {
	if _, _, zone, err := NormalizeTaskRunWindow(false, -1, -1, ""); err != nil || zone != DefaultTaskRunWindowTimezone {
		t.Fatalf("disabled window: zone=%q err=%v", zone, err)
	}
	if _, _, _, err := NormalizeTaskRunWindow(true, 0, 0, "Asia/Shanghai"); !errors.Is(err, ErrTaskRunWindowInvalid) {
		t.Fatalf("equal endpoints must fail: %v", err)
	}
	if _, _, _, err := NormalizeTaskRunWindow(true, 60, 120, "Not/AZone"); !errors.Is(err, ErrTaskRunWindowInvalid) {
		t.Fatalf("invalid timezone must fail: %v", err)
	}
}

func TestTaskRunWindowNextEnd(t *testing.T) {
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name       string
		start      int
		end        int
		now        time.Time
		wantDay    int
		wantHour   int
		wantMinute int
	}{
		{name: "before daytime window", start: 8 * 60, end: 18 * 60, now: time.Date(2026, 10, 22, 7, 0, 0, 0, loc), wantDay: 22, wantHour: 18},
		{name: "after daytime window", start: 8 * 60, end: 18 * 60, now: time.Date(2026, 10, 22, 20, 0, 0, 0, loc), wantDay: 23, wantHour: 18},
		{name: "overnight gap", start: 22 * 60, end: 6*60 + 30, now: time.Date(2026, 10, 22, 12, 0, 0, 0, loc), wantDay: 23, wantHour: 6, wantMinute: 30},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := TaskRunWindowNextEnd(true, tt.start, tt.end, "Asia/Shanghai", tt.now)
			if err != nil {
				t.Fatal(err)
			}
			local := got.In(loc)
			if local.Day() != tt.wantDay || local.Hour() != tt.wantHour || local.Minute() != tt.wantMinute {
				t.Fatalf("next end=%s", local)
			}
		})
	}
}
