package db

import (
	"errors"
	"fmt"
	"strings"
	"time"
	_ "time/tzdata"
)

const DefaultTaskRunWindowTimezone = "Asia/Shanghai"

var ErrTaskRunWindowInvalid = errors.New("invalid task run window")

// NormalizeTaskRunWindow validates a daily task execution window. The start is
// inclusive and the end is exclusive. start > end represents a window crossing
// midnight, for example 22:00-06:00.
func NormalizeTaskRunWindow(enabled bool, startMinute, endMinute int, timezone string) (int, int, string, error) {
	timezone = strings.TrimSpace(timezone)
	if timezone == "" {
		timezone = DefaultTaskRunWindowTimezone
	}
	if !enabled {
		return 0, 0, timezone, nil
	}
	if startMinute < 0 || startMinute >= 24*60 || endMinute < 0 || endMinute >= 24*60 {
		return 0, 0, "", fmt.Errorf("%w: start/end minute must be between 0 and 1439", ErrTaskRunWindowInvalid)
	}
	if startMinute == endMinute {
		return 0, 0, "", fmt.Errorf("%w: start and end must differ", ErrTaskRunWindowInvalid)
	}
	if _, err := time.LoadLocation(timezone); err != nil {
		return 0, 0, "", fmt.Errorf("%w: timezone %q: %v", ErrTaskRunWindowInvalid, timezone, err)
	}
	return startMinute, endMinute, timezone, nil
}

// TaskRunWindowOpen reports whether now falls inside a validated daily window.
func TaskRunWindowOpen(enabled bool, startMinute, endMinute int, timezone string, now time.Time) (bool, error) {
	startMinute, endMinute, timezone, err := NormalizeTaskRunWindow(enabled, startMinute, endMinute, timezone)
	if err != nil {
		return false, err
	}
	if !enabled {
		return true, nil
	}
	loc, err := time.LoadLocation(timezone)
	if err != nil {
		return false, err
	}
	local := now.In(loc)
	minute := local.Hour()*60 + local.Minute()
	if startMinute < endMinute {
		return minute >= startMinute && minute < endMinute, nil
	}
	return minute >= startMinute || minute < endMinute, nil
}

// TaskRunWindowNextEnd returns the next wall-clock occurrence of the window's
// end in its configured timezone. It is used by "run now" to grant a one-shot
// override that lasts through the next scheduled window, then expires.
func TaskRunWindowNextEnd(enabled bool, startMinute, endMinute int, timezone string, now time.Time) (time.Time, error) {
	_, endMinute, timezone, err := NormalizeTaskRunWindow(enabled, startMinute, endMinute, timezone)
	if err != nil {
		return time.Time{}, err
	}
	if !enabled {
		return time.Time{}, fmt.Errorf("%w: run window is disabled", ErrTaskRunWindowInvalid)
	}
	loc, err := time.LoadLocation(timezone)
	if err != nil {
		return time.Time{}, err
	}
	local := now.In(loc)
	end := time.Date(local.Year(), local.Month(), local.Day(), endMinute/60, endMinute%60, 0, 0, loc)
	if !end.After(local) {
		end = end.AddDate(0, 0, 1)
	}
	return end, nil
}
