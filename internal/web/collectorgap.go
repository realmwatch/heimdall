// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"slices"

	"github.com/realmwatch/heimdall/internal/report"
	"github.com/realmwatch/heimdall/internal/store"
	"github.com/realmwatch/heimdall/internal/updates"
)

// collectorGap is the banner for hosts whose collector is too old to
// report some of what the hub shows: how many, what's blind there, and
// how to upgrade them. Nil when every collector reports everything.
type collectorGap struct {
	Hosts, Total int    // hosts lacking a feature, of the hosts reporting
	Latest       string // updates.CollectorChanged, without the v
	Features     []gapFeature
	Rows         []gapHost
	// Upgrades propose the upgrade for the hosts the viewer may operate,
	// one link per org (only when the change tool takes collector.upgrade);
	// with none, the page says how to upgrade on the server.
	Upgrades []orgLink
}

// gapFeature is one feature hosts lack, and on how many.
type gapFeature struct {
	updates.CollectorFeature
	N int
}

// gapHost is one host lacking features.
type gapHost struct {
	Org, Name, URL string
	Version        string
	Missing        []string // feature names, newest first
}

// newCollectorGap builds the banner from reported hosts, counting only the
// features keep accepts (nil: all). canOperate says whether the viewer may
// propose changes in an org.
func newCollectorGap(c ChangeLink, hosts []report.Host, ids map[string]int64, keep func(string) bool, canOperate func(int64) bool) *collectorGap {
	g := &collectorGap{Latest: trimV(updates.CollectorChanged)}
	counts := map[string]int{}
	var upgrade []fleetHost
	for _, h := range hosts {
		g.Total++
		if h.Collector == nil {
			continue
		}
		var missing []string
		for _, f := range h.Collector.MissingFeatures {
			if keep != nil && !keep(f.Key) {
				continue
			}
			counts[f.Key]++
			missing = append(missing, f.Name)
		}
		if len(missing) == 0 {
			continue
		}
		g.Hosts++
		g.Rows = append(g.Rows, gapHost{Org: h.Org, Name: h.Name, URL: hostURL(h.Org, h.Name) + "#collector-gap",
			Version: h.Collector.Version, Missing: missing})
		if id, ok := ids[h.Org]; ok && canOperate(id) {
			upgrade = append(upgrade, fleetHost{Host: store.Host{OrgSlug: h.Org, Name: h.Name}, CollectorBehind: true})
		}
	}
	if g.Hosts == 0 {
		return nil
	}
	for _, f := range updates.CollectorFeatures {
		if n := counts[f.Key]; n > 0 {
			g.Features = append(g.Features, gapFeature{CollectorFeature: f, N: n})
		}
	}
	slices.SortStableFunc(g.Rows, func(a, b gapHost) int {
		if c := len(b.Missing) - len(a.Missing); c != 0 {
			return c
		}
		if a.Org != b.Org {
			if a.Org < b.Org {
				return -1
			}
			return 1
		}
		if a.Name < b.Name {
			return -1
		}
		if a.Name > b.Name {
			return 1
		}
		return 0
	})
	g.Upgrades = c.fleetCollectorLinks(upgrade)
	return g
}

// cryptoFeature: the collector features /crypto depends on.
func cryptoFeature(key string) bool {
	return key == updates.FeatureCrypto || key == updates.FeatureTLSProbes || key == updates.FeatureLoginKeys || key == updates.FeaturePQInventory || key == updates.FeatureTLSTraffic
}

func trimV(v string) string {
	if len(v) > 0 && v[0] == 'v' {
		return v[1:]
	}
	return v
}

// orgIDs maps the orgs' slugs to their IDs.
func orgIDs(orgs []store.Org) map[string]int64 {
	out := make(map[string]int64, len(orgs))
	for _, o := range orgs {
		out[o.Slug] = o.ID
	}
	return out
}
