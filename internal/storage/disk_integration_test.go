//go:build integration

package storage_test

import (
	"testing"

	"github.com/duongbui234/siem-go/internal/platform/offsets"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// TestDisk: siem_reader đọc được cỡ kho và chỗ trống mà không cần quyền gì thêm, và cỡ tăng khi có thêm log.
func TestDisk(t *testing.T) {
	t.Parallel()
	db := chtest.Database(t)
	e := reader(t, chtest.Config(db, "siem_reader"))
	before, free, err := e.Disk(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if free < 1<<20 {
		t.Errorf("chỗ trống %d byte: không phải số thật", free)
	}
	fill(t, db, topicNow, 0, offsets.NewSet(offsets.Range{From: 0, To: 20000}))
	after, _, err := e.Disk(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if after < before+10_000 {
		t.Errorf("cỡ kho %d → %d sau 20.000 dòng, muốn tăng", before, after)
	}
}
