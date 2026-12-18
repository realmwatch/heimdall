package store

import (
	"context"
	"testing"
	"time"
)

// TestRecordFeedRunEveryFeed: feed_state's CHECK names every feed the
// syncer runs (internal/findings/sync.go) and `heimdall feeds sync`'s news;
// a feed missing from it can't record its runs.
func TestRecordFeedRunEveryFeed(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	for _, feed := range []string{"kev", "endoflife", "releases", "nginx", "php", "osv", "epss", "news"} {
		if err := s.RecordFeedRun(ctx, feed, time.Now(), nil); err != nil {
			t.Errorf("RecordFeedRun(%q): %v", feed, err)
		}
	}
}
