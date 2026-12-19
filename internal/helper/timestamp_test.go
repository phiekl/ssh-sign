// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package helper

import (
	"strings"
	"testing"
	"time"
)

func TestParseTimestampUsesLocalTimeForZonelessValues(t *testing.T) {
	previousLocal := time.Local
	time.Local = time.FixedZone("test-local", 60*60)
	t.Cleanup(func() { time.Local = previousLocal })

	for _, input := range []string{"2026-01-15", "2026-01-15 12:30:45"} {
		parsed, err := ParseTimestamp(input)
		if err != nil {
			t.Fatalf("ParseTimestamp(%q) error = %v", input, err)
		}
		_, offset := parsed.Zone()
		if offset != 60*60 {
			t.Errorf("ParseTimestamp(%q) offset = %d, want %d", input, offset, 60*60)
		}
	}
}

func TestParseTimestampPreservesExplicitZone(t *testing.T) {
	previousLocal := time.Local
	time.Local = time.FixedZone("test-local", 60*60)
	t.Cleanup(func() { time.Local = previousLocal })

	parsed, err := ParseTimestamp("2026-01-15T00:00:00Z")
	if err != nil {
		t.Fatalf("ParseTimestamp() error = %v", err)
	}
	_, offset := parsed.Zone()
	if offset != 0 {
		t.Errorf("ParseTimestamp() offset = %d, want 0", offset)
	}
}

func TestLocalTimeZoneFallback(t *testing.T) {
	// Simulate Go falling back to UTC when it cannot load a zone file.
	previous := time.Local
	time.Local = time.UTC
	t.Cleanup(func() { time.Local = previous })
	for tz, want := range map[string]int{
		"": 0, "UTC": 0, ":UTC": 0, "UTC0": 0, "<-05>5": -5 * 3600,
		"ABC+03": -3 * 3600, "<+0530>-5:30": 5*3600 + 30*60,
		"ABC0:45:15": -(45*60 + 15),
	} {
		t.Setenv("TZ", tz)
		parsed, err := ParseTimestamp("2026-01-15 12:30:45")
		if err != nil {
			t.Errorf("TZ=%q: %v", tz, err)
		} else if _, offset := parsed.Zone(); offset != want {
			t.Errorf("TZ=%q: offset = %d, want %d", tz, offset, want)
		}
	}
	for _, tz := range []string{
		"EST5EDT,M3.2.0,M11.1.0", "Missing/Zone", "ABC25", "ABC3:60", "ABC3:00:",
		"ABC3:00:00:00", "<-05", "<->5", "ABC--5", "AB3",
	} {
		t.Setenv("TZ", tz)
		if _, err := ParseTimestamp("2026-01-15"); err == nil || !strings.Contains(err.Error(), "unsupported TZ") {
			t.Errorf("TZ=%q: error = %v, want an unsupported time zone error", tz, err)
		}
		if _, err := ParseTimestamp("2026-01-15T00:00:00Z"); err != nil {
			t.Errorf("TZ=%q: explicit UTC timestamp: %v", tz, err)
		}
	}
}

func TestParseTimestampRFC1123Zones(t *testing.T) {
	for _, input := range []string{
		"Thu, 15 Jan 2026 00:00:00 UTC",
		"Thu, 15 Jan 2026 00:00:00 GMT",
		"Thu, 15 Jan 2026 00:00:00 +0200",
	} {
		if _, err := ParseTimestamp(input); err != nil {
			t.Errorf("ParseTimestamp(%q) error = %v", input, err)
		}
	}

	const ambiguous = "Thu, 15 Jan 2026 00:00:00 EST"
	if _, err := ParseTimestamp(ambiguous); err == nil ||
		!strings.Contains(err.Error(), "ambiguous RFC1123 timezone") {
		t.Errorf("ParseTimestamp(%q) error = %v, want an ambiguous-zone error", ambiguous, err)
	}
}
