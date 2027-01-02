package update

import "strings"

// Update modes. A server flag or environment override wins when valid.
// Otherwise the stored SQLite metadata value wins. Otherwise the default is prompt ("Ask me").
const (
	ModeOff    = "off"
	ModePrompt = "prompt"
	ModeAuto   = "auto"

	// ModeKey is the SQLite metadata key storing the operator's update mode choice.
	ModeKey = "update_mode"
)

// ParseMode accepts "off", "prompt", and "auto". Anything else returns "", false.
func ParseMode(s string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case ModeOff:
		return ModeOff, true
	case ModePrompt:
		return ModePrompt, true
	case ModeAuto:
		return ModeAuto, true
	default:
		return "", false
	}
}

// ResolveMode applies pinned override first, then stored setting, then default ModePrompt.
func ResolveMode(pinned, stored string) string {
	if mode, ok := ParseMode(pinned); ok {
		return mode
	}
	if mode, ok := ParseMode(stored); ok {
		return mode
	}
	return ModePrompt
}
