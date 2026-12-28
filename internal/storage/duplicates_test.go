package storage

import (
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

// Cụm không vượt trần dòng, một giờ quá trần đứng một mình, và một dòng tới muộn làm cả cụm tìm về sau.
func TestClusters(t *testing.T) {
	t.Parallel()
	at := func(h int) time.Time { return time.Date(2026, 1, 1, h, 0, 0, 0, time.UTC) }
	for name, tc := range map[string]struct {
		hours []hourRows
		want  []hourCluster
	}{
		"không có giờ nào": {},
		"vừa trần": {
			hours: []hourRows{{hour: at(1), rows: 4}, {hour: at(3), rows: 6}},
			want:  []hourCluster{{first: at(1), last: at(3)}},
		},
		"quá trần thì sang cụm mới": {
			hours: []hourRows{{hour: at(1), rows: 6}, {hour: at(2), rows: 5, late: 1}, {hour: at(3), rows: 5}},
			want:  []hourCluster{{first: at(1), last: at(1)}, {first: at(2), last: at(3), late: true}},
		},
		"một giờ quá trần": {
			hours: []hourRows{{hour: at(1), rows: 30}, {hour: at(2), rows: 1}},
			want:  []hourCluster{{first: at(1), last: at(1)}, {first: at(2), last: at(2)}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if diff := cmp.Diff(tc.want, clusters(tc.hours, 10), cmp.AllowUnexported(hourCluster{})); diff != "" {
				t.Errorf("cụm (-muốn +được):\n%s", diff)
			}
		})
	}
}
