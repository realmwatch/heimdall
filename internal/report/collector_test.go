// SPDX-License-Identifier: AGPL-3.0-or-later

package report

import (
	"testing"

	"github.com/realmwatch/heimdall/internal/cryptoinv"
	"github.com/realmwatch/heimdall/internal/updates"
)

func TestCollectorState(t *testing.T) {
	if collectorState(" ", false) != nil {
		t.Error("no version: no state")
	}
	c := collectorState("0.5.52", false)
	if c.Version != "0.5.52" || !c.Behind || len(c.MissingFeatures) != 4 || !c.Lacks(updates.FeatureAptTrust) || !c.Lacks(updates.FeatureTLSProbes) || !c.Lacks(updates.FeatureTLSTraffic) || !c.Lacks(updates.FeaturePQInventory) || c.Lacks(updates.FeatureCrypto) {
		t.Errorf("0.5.52: %+v", c)
	}
	if w := collectorState("0.4.0", true); !w.Behind || len(w.MissingFeatures) != 0 || w.MissingFeatures == nil {
		t.Errorf("windows: %+v", w)
	}
	var none *CollectorState
	if none.Lacks(updates.FeatureCrypto) {
		t.Error("nil state lacks nothing it can name")
	}
}

func TestMarkCollectorNeeds(t *testing.T) {
	issues := func() *cryptoinv.Inventory {
		return &cryptoinv.Inventory{Issues: []cryptoinv.Issue{
			{Key: cryptoinv.IssueTLSOld, Verdict: cryptoinv.VerdictConfigured},
			{Key: cryptoinv.IssueSSHUnknown, Verdict: cryptoinv.VerdictUnknown},
			{Key: cryptoinv.IssueRSA2048, Verdict: cryptoinv.VerdictPlan},
		}}
	}
	inv := issues()
	markCollectorNeeds(inv, collectorState("0.5.52", false))
	if inv.Issues[0].NeedsCollector != "0.5.53" || inv.Issues[1].NeedsCollector != "0.5.53" || inv.Issues[2].NeedsCollector != "" {
		t.Errorf("old collector: %+v", inv.Issues)
	}
	inv = issues()
	markCollectorNeeds(inv, collectorState("0.5.53", false))
	for _, is := range inv.Issues {
		if is.NeedsCollector != "" {
			t.Errorf("current collector: %+v", is)
		}
	}
	// Tested and accepted needs nothing more.
	inv = &cryptoinv.Inventory{Issues: []cryptoinv.Issue{{Key: cryptoinv.IssueTLSOld, Verdict: cryptoinv.VerdictAccepted}}}
	markCollectorNeeds(inv, collectorState("0.5.52", false))
	markCollectorNeeds(nil, collectorState("0.5.52", false))
	if inv.Issues[0].NeedsCollector != "" {
		t.Error("an accepted verdict needs no collector")
	}
}
