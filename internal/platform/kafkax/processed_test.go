package kafkax_test

import (
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/platform/kafkax"
)

// Processed trả mỗi partition một vị trí sau bản cao nhất, kèm giờ của đúng bản đó, kể cả khi bản ghi các partition
// xen nhau và không theo thứ tự.
func TestProcessed(t *testing.T) {
	t.Parallel()
	at := time.UnixMilli(1_798_600_000_000)
	rec := func(partition int32, offset int64) *kafkax.Record {
		return &kafkax.Record{Topic: "events.norm", Partition: partition, Offset: offset, Timestamp: at.Add(time.Duration(offset) * time.Second)}
	}
	got := kafkax.Processed([]*kafkax.Record{rec(3, 41), rec(0, 0), rec(3, 40)})
	want := []kafkax.Position{
		{Topic: "events.norm", Partition: 3, Offset: 42, Metadata: "1798600041000"},
		{Topic: "events.norm", Partition: 0, Offset: 1, Metadata: "1798600000000"},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Processed (-muốn +được):\n%s", diff)
	}
	if got := kafkax.Processed(nil); got != nil {
		t.Errorf("Processed(nil) = %v, muốn nil", got)
	}
}
