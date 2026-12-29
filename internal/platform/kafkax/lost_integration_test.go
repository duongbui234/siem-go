//go:build integration

package kafkax_test

import (
	"context"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/twmb/franz-go/pkg/kadm"

	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// TestConsumer_TakeLost_DeletedBeforeRead_INV06: nhóm commit tới bản ghi thứ 3 rồi nghỉ; Kafka xoá tới bản ghi thứ 7
// (kafka-delete-records). Thành viên sau đọc tiếp và biết đã mất 4 bản ghi, từ giờ của bản ghi cuối đã xử lý tới giờ
// của bản ghi đầu còn lại.
func TestConsumer_TakeLost_DeletedBeforeRead_INV06(t *testing.T) {
	t.Parallel()
	topic := testkit.Topic(t, 1)
	group := testkit.Name(t, "group")
	if err := newProducer(t).ProduceSync(t.Context(), records(topic, 10)...); err != nil {
		t.Fatalf("ProduceSync: %v", err)
	}
	first := newConsumer(t, group, topic)
	recs := holdN(t, first, 10)
	if err := first.CommitPositions(t.Context(), kafkax.Processed(recs[:3])); err != nil {
		t.Fatalf("CommitPositions: %v", err)
	}
	if got := first.TakeLost(); got != nil {
		t.Errorf("TakeLost khi đọc liền mạch = %+v, muốn rỗng", got)
	}
	first.Close(t.Context())

	offsets := kadm.Offsets{}
	offsets.Add(kadm.Offset{Topic: topic, Partition: 0, At: 7})
	deleted, err := testkit.Admin(t).DeleteRecords(t.Context(), offsets)
	if err == nil {
		err = deleted.Error()
	}
	if err != nil {
		t.Fatalf("DeleteRecords: %v", err)
	}

	second := newConsumer(t, group, topic)
	defer second.Close(context.Background())
	left := holdN(t, second, 3)
	want := []kafkax.Lost{{Topic: topic, Records: 4, From: recs[2].Timestamp, To: left[0].Timestamp}}
	if diff := cmp.Diff(want, second.TakeLost()); diff != "" {
		t.Errorf("TakeLost (-muốn +nhận):\n%s", diff)
	}
}
