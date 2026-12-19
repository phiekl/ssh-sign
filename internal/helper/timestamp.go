// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package helper

import (
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ParseTimestamp parses a user-supplied timestamp. It accepts RFC3339 and
// RFC1123, and "YYYY-MM-DD[ HH:MM:SS]" in the local time zone.
func ParseTimestamp(s string) (time.Time, error) {
	zonedFormats := []string{
		time.RFC3339Nano,
		time.RFC3339,
		time.RFC1123Z,
	}

	for _, format := range zonedFormats {
		t, err := time.Parse(format, s)
		if err == nil {
			return t, nil
		}
	}
	if t, err := time.Parse(time.RFC1123, s); err == nil {
		fields := strings.Fields(s)
		zone := fields[len(fields)-1]
		if zone != "UTC" && zone != "GMT" {
			return time.Time{}, fmt.Errorf(
				"ambiguous RFC1123 timezone %q; use a numeric offset, UTC, or GMT", zone,
			)
		}
		return t, nil
	}

	loc, err := LocalTimeZone()
	if err != nil {
		return time.Time{}, err
	}
	localFormats := []string{time.DateTime, time.DateOnly}
	for _, format := range localFormats {
		t, err := time.ParseInLocation(format, s, loc)
		if err == nil {
			return t, nil
		}
	}

	return time.Time{}, fmt.Errorf(
		"accepted timestamp formats: %v",
		slices.Concat(zonedFormats, []string{time.RFC1123}, localFormats),
	)
}

// LocalTimeZone handles fixed POSIX offsets that Git's localtime understands
// but Go's zoneinfo loader silently replaces with UTC.
func LocalTimeZone() (*time.Location, error) {
	if time.Local.String() != "UTC" {
		return time.Local, nil
	}
	tz := strings.TrimPrefix(os.Getenv("TZ"), ":")
	switch tz {
	case "", "UTC", "GMT":
		return time.UTC, nil
	}
	if offset, ok := fixedTZOffset(tz); ok {
		return time.FixedZone("", offset), nil
	}
	return nil, fmt.Errorf("unsupported TZ %q: use a named time zone or UTC", tz)
}

// fixedTZOffset parses std[+-]hh[:mm[:ss]]. POSIX gives the offset
// from local time to UTC, the opposite of time.FixedZone.
func fixedTZOffset(tz string) (int, bool) {
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	if rest, quoted := strings.CutPrefix(tz, "<"); quoted {
		name, offset, ok := strings.Cut(rest, ">")
		if !ok || len(name) < 3 || strings.Trim(name, letters+"0123456789+-") != "" {
			return 0, false
		}
		tz = offset
	} else {
		offset := strings.TrimLeft(tz, letters)
		if len(tz)-len(offset) < 3 {
			return 0, false
		}
		tz = offset
	}
	sign := -1
	if strings.HasPrefix(tz, "-") {
		sign = 1
		tz = tz[1:]
	} else {
		tz = strings.TrimPrefix(tz, "+")
	}
	var seconds int
	for _, unit := range []int{3600, 60, 1} {
		field, rest, more := strings.Cut(tz, ":")
		n, err := strconv.ParseUint(field, 10, 8)
		if err != nil || len(field) > 2 || n > 59 || (unit == 3600 && n > 24) {
			return 0, false
		}
		seconds += int(n) * unit
		if !more {
			return sign * seconds, true
		}
		tz = rest
	}
	return 0, false
}
