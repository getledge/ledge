package model

import (
	"encoding/json"
	"regexp"
	"time"
)

var hexRe = regexp.MustCompile(`^[0-9a-f]+$`)

// ValidTraceID reports whether s is a valid W3C 16-byte lowercase hex trace ID
// (32 lowercase hex characters, not all zeroes).
func ValidTraceID(s string) bool {
	return len(s) == 32 && hexRe.MatchString(s) && s != "00000000000000000000000000000000"
}

func validateEvent(e *Event, now time.Time) error {
	if err := validateEventShape(e); err != nil {
		return err
	}
	return AdmitEventTime(e.EventTimeMicros, now)
}

func validateEventShape(e *Event) error {
	if !uuidRe.MatchString(e.EventID) {
		return ErrValidation
	}
	micros, err := parseEventTime(e.EventTime)
	if err != nil {
		return err
	}
	e.EventTimeMicros = micros

	if e.SeverityNumber < 1 || e.SeverityNumber > 24 {
		return ErrValidation
	}
	group := (e.SeverityNumber - 1) / 4
	if e.SeverityText != severityTexts[group] {
		return ErrValidation
	}

	if len(e.Message) > 16*1024 {
		return ErrValidation
	}

	if err := ValidateAttributes(e.Attributes); err != nil {
		return err
	}

	if e.TraceID != nil {
		if !ValidTraceID(*e.TraceID) {
			return ErrValidation
		}
	}
	if e.SpanID != nil {
		if e.TraceID == nil {
			return ErrValidation
		}
		if len(*e.SpanID) != 16 || !hexRe.MatchString(*e.SpanID) || *e.SpanID == "0000000000000000" {
			return ErrValidation
		}
	}

	compact, err := json.Marshal(e)
	if err != nil || len(compact) > 32*1024 {
		return ErrValidation
	}
	return nil
}
