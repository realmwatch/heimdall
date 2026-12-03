// SPDX-License-Identifier: AGPL-3.0-or-later

package updates

import "testing"

// Every feature names a release, newest first, none past the last
// collector change (a collector that isn't behind lacks nothing).
func TestCollectorFeatures(t *testing.T) {
	seen := map[string]bool{}
	for i, f := range CollectorFeatures {
		if !tagRe.MatchString(f.Since) || f.Key == "" || f.Name == "" || f.Blind == "" || seen[f.Key] {
			t.Errorf("feature %+v", f)
		}
		seen[f.Key] = true
		if Newer(f.Since, CollectorChanged) {
			t.Errorf("%s since %s, past CollectorChanged %s", f.Key, f.Since, CollectorChanged)
		}
		if i > 0 && Newer(f.Since, CollectorFeatures[i-1].Since) {
			t.Errorf("%s out of order", f.Key)
		}
	}
	if len(MissingFeatures(CollectorChanged)) != 0 {
		t.Error("a current collector lacks something")
	}
}

func TestMissingFeatures(t *testing.T) {
	keys := func(v string) (out []string) {
		for _, f := range MissingFeatures(v) {
			out = append(out, f.Key)
		}
		return out
	}
	if got := keys("0.5.51"); len(got) != 5 || got[0] != FeaturePQInventory || got[1] != FeatureTLSTraffic || got[2] != FeatureTLSProbes || got[3] != FeatureCrypto || got[4] != FeatureLoginKeys {
		t.Errorf("0.5.51 lacks %v", got)
	}
	if got := keys("v0.5.52"); len(got) != 3 || got[0] != FeaturePQInventory || got[1] != FeatureTLSTraffic || got[2] != FeatureTLSProbes {
		t.Errorf("v0.5.52 lacks %v", got)
	}
	if got := keys("0.5.53"); len(got) != 2 || got[0] != FeaturePQInventory || got[1] != FeatureTLSTraffic {
		t.Errorf("0.5.53 lacks %v", got)
	}
	if got := keys("0.5.57"); got != nil {
		t.Errorf("0.5.57 lacks %v", got)
	}
	if len(keys("0.4.40")) != len(CollectorFeatures) {
		t.Error("a very old collector should lack everything")
	}
	for _, v := range []string{"", "dev", "0.5", "1.2.3-rc1"} {
		if MissingFeatures(v) != nil {
			t.Errorf("%q isn't a release: nothing known missing", v)
		}
	}
	if !Lacks("0.5.52", FeatureTLSProbes) || Lacks("0.5.53", FeatureTLSProbes) || Lacks("", FeatureCrypto) || Lacks("0.5.40", "nope") {
		t.Error("Lacks")
	}
	if CollectorFeatureOf(FeatureCrypto).Since != "v0.5.52" || CollectorFeatureOf("nope").Key != "" {
		t.Error("CollectorFeatureOf")
	}
}
