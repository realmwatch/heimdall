// SPDX-License-Identifier: AGPL-3.0-or-later

package report

import (
	"strings"

	"github.com/realmwatch/heimdall/internal/cryptoinv"
	"github.com/realmwatch/heimdall/internal/updates"
)

// CollectorState is a host's collector as its last report gave it.
type CollectorState struct {
	Version string `json:"version"`
	// Behind: upgrading it would change it (updates.CollectorBehind).
	Behind bool `json:"behind"`
	// MissingFeatures are what the hub can't see on the host until its
	// collector is upgraded, newest first (none on Windows, whose
	// collector has none of them).
	MissingFeatures []updates.CollectorFeature `json:"missing_features"`
}

// Lacks reports whether the collector predates the feature with key.
func (c *CollectorState) Lacks(key string) bool {
	if c == nil {
		return false
	}
	for _, f := range c.MissingFeatures {
		if f.Key == key {
			return true
		}
	}
	return false
}

// collectorState is a host's collector at version v; nil when the report
// doesn't say.
func collectorState(v string, windows bool) *CollectorState {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil
	}
	c := &CollectorState{Version: v, Behind: updates.CollectorBehind(v), MissingFeatures: []updates.CollectorFeature{}}
	if !windows {
		if m := updates.MissingFeatures(v); m != nil {
			c.MissingFeatures = m
		}
	}
	return c
}

// markCollectorNeeds notes, on the crypto issues an older collector
// leaves untested or unknown, the collector version that would settle
// them.
func markCollectorNeeds(inv *cryptoinv.Inventory, c *CollectorState) {
	if inv == nil || !c.Lacks(updates.FeatureTLSProbes) {
		return
	}
	need := strings.TrimPrefix(updates.CollectorFeatureOf(updates.FeatureTLSProbes).Since, "v")
	for i := range inv.Issues {
		is := &inv.Issues[i]
		switch {
		case is.Key == cryptoinv.IssueTLSOld && is.Verdict == cryptoinv.VerdictConfigured,
			is.Key == cryptoinv.IssueSSHUnknown:
			is.NeedsCollector = need
		}
	}
}
