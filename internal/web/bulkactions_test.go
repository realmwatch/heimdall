package web

import (
	"slices"
	"testing"

	"github.com/realmwatch/heimdall/internal/apttrust"
	"github.com/realmwatch/heimdall/internal/config"
)

// TestBulkFixesAreConfigurable: every fix offered for several hosts at
// once can be listed in change_link.bulk_actions; otherwise the hub
// refuses to start with a config that turns its bulk link on.
func TestBulkFixesAreConfigurable(t *testing.T) {
	bulk := map[string]cryptoFix{apttrust.ActionRepoKey: aptRepoKeyFix}
	for action, f := range cryptoFixes {
		bulk[action] = f
	}
	for action, f := range bulk {
		if f.bulk && !slices.Contains(config.BulkActionNames, action) {
			t.Errorf("%s is a bulk fix but not in config.BulkActionNames", action)
		}
	}
	c := config.ChangeLink{BulkActions: []string{apttrust.ActionRepoKey}}
	if !c.Bulk(apttrust.ActionRepoKey) {
		t.Errorf("Bulk(%s) = false with it listed", apttrust.ActionRepoKey)
	}
}
