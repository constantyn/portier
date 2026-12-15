// Package ports holds the narrow contracts and data types features use to talk
// to each other. Features never import one another; app wires implementations.
package ports

import (
	"time"

	"github.com/constantyn/portier/internal/shared/config"
)

// AuditEntry is one request-log row (design §5.8).
type AuditEntry struct {
	TS         time.Time
	CallerNode string
	CallerTags string
	Device     string
	Method     string
	Path       string
	Decision   string // allow | deny
	Reason     string
	Status     int
	BytesOut   int64
	DurationMS int64
}

type AuditWriter interface{ Add(AuditEntry) }

type AuditReader interface {
	Recent(n int) ([]AuditEntry, error)
}

// DeviceHealth is the last known state of a device.
type DeviceHealth struct {
	OK     bool
	Detail string
	At     time.Time
}

type HealthSource interface {
	Health() map[string]DeviceHealth
}

// Authorizer decides whether a rule set permits a method on a sanitised path.
type Authorizer interface {
	Allowed(rules []config.Rule, method, path string) bool
}
