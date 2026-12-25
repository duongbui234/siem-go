//go:build integration

package storage_test

import (
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/storage"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// TestEvents_Kept: kho nói đúng hạn của dòng nhận sau cùng trong từng lớp, bằng tài khoản chỉ đọc, và
// TTL thật của bảng. Dòng nhận sau cùng được ghi trước để bài không xanh nhờ thứ tự ghi; hai dòng cùng
// giờ nhận mang hai hạn thì lấy hạn ngắn.
func TestEvents_Kept(t *testing.T) {
	t.Parallel()
	db := chtest.Database(t)
	events := reader(t, chtest.Config(db, "siem_reader"))

	empty, err := events.Kept(t.Context())
	if err != nil {
		t.Fatalf("Kept trên kho trống: %v", err)
	}
	if diff := cmp.Diff(storage.Kept{TTL: storage.ExpiresTTL, Newest: map[int]storage.NewestRow{}}, empty); diff != "" {
		t.Errorf("kho trống (-muốn +được):\n%s", diff)
	}

	now := time.Now().UTC().Truncate(time.Second)
	old, day := now.Add(-50*time.Hour), 24*time.Hour
	ins, err := chquery.OpenInserter(chtest.Config(db, "siem_writer"))
	if err != nil {
		t.Fatalf("OpenInserter: %v", err)
	}
	defer func() { _ = ins.Close() }()
	id := func(n byte) string { return string(append(make([]byte, 15), n)) }
	if err := ins.Insert(t.Context(), "events", "kept-test", []chquery.Column{
		{Name: "event_id", Values: []string{id(1), id(2), id(3), id(4)}},
		{Name: "storage_class", Values: []uint8{0, 0, 0, 2}},
		{Name: "time", Values: []time.Time{now, now, old, old}},
		{Name: "received_at", Values: []time.Time{now, now, old, old}},
		{Name: "expires_at", Values: []time.Time{now.Add(30 * day), now.Add(20 * day), old.Add(90 * day), old.Add(365 * day)}},
	}); err != nil {
		t.Fatalf("Insert: %v", err)
	}
	testkit.ClickHouseExec(t, "ALTER TABLE "+db+".events REMOVE TTL")

	got, err := events.Kept(t.Context())
	if err != nil {
		t.Fatalf("Kept: %v", err)
	}
	want := storage.Kept{TTL: "", Newest: map[int]storage.NewestRow{
		0: {ReceivedAt: now, ExpiresAt: now.Add(20 * day)},
		2: {ReceivedAt: old, ExpiresAt: old.Add(365 * day)},
	}}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Kept (-muốn +được):\n%s", diff)
	}
}
