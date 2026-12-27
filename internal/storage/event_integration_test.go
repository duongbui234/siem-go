//go:build integration

package storage_test

import (
	"crypto/rand"
	"encoding/hex"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// Đọc một sự kiện cho trang xem sự kiện: đủ mọi cột trang hiện, một lần dù kho có hai bản, và không bao giờ ra
// ngoài tập nguồn được đọc.
func TestEvent_ReadOne_INV11(t *testing.T) {
	t.Parallel()
	one := event{
		n: 1, user: "root", host: "web-1", src: "10.1.1.1", port: 4022, class: 3002, status: 2,
		raw: "Failed password for root", dns: "evil.example", unmapped: `{"sig":"1010"}`,
	}
	_, events := kho(t, []event{one, one, {n: 2, raw: "khác nguồn", source: "vpn"}})
	at := base.Add(time.Second)

	for _, tc := range []struct {
		name    string
		at      time.Time
		id      string
		sources query.Sources
		found   bool
	}{
		{name: "trong phạm vi", at: at, id: id(1), sources: query.OnlySources([]string{"bastion"}), found: true},
		{name: "mọi nguồn", at: at, id: id(1), sources: query.AllSources(), found: true},
		{name: "nguồn ngoài phạm vi", at: at, id: id(1), sources: query.OnlySources([]string{"vpn"})},
		{name: "nguồn bị loại", at: at, id: id(1), sources: query.AllSources("bastion")},
		{name: "không nguồn nào", at: at, id: id(1), sources: query.OnlySources(nil)},
		{name: "sai giờ", at: at.Add(time.Millisecond), id: id(1), sources: query.AllSources()},
		{name: "không có mã đó", at: at, id: id(9), sources: query.AllSources()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, found, err := events.Event(t.Context(), tc.at, tc.id, tc.sources)
			if err != nil {
				t.Fatal(err)
			}
			if found != tc.found {
				t.Fatalf("found = %v", found)
			}
			if !found {
				return
			}
			want := map[query.Field]string{
				query.FieldEventID: id(1), query.FieldSourceID: "bastion", query.FieldUserName: "root",
				query.FieldDeviceHostname: "web-1", query.FieldSrcIP: "10.1.1.1", query.FieldSrcPort: "4022",
				query.FieldClassUID: "3002", query.FieldStatusID: "2", query.FieldRawData: "Failed password for root",
				query.FieldDNSQuery: "evil.example", query.FieldUnmapped: `{"sig":"1010"}`,
			}
			for f, v := range want {
				if got.Row.Values[f] != v {
					t.Errorf("trường %d = %q, muốn %q", f, got.Row.Values[f], v)
				}
			}
			if !got.Row.Time.Equal(at) || !got.ReceivedAt.Equal(at) || got.IngestedAt.IsZero() {
				t.Errorf("giờ: %v, nhận %v, vào kho %v", got.Row.Time, got.ReceivedAt, got.IngestedAt)
			}
			names := make([]string, len(got.Others))
			for i, c := range got.Others {
				names[i] = c.Name
			}
			if diff := cmp.Diff([]string{"source_auth", "parser_version", "ocsf_version", "http_url", "http_status", "src_country"}, names); diff != "" {
				t.Errorf("cột chỉ để xem (-muốn +được):\n%s", diff)
			}
		})
	}
}

// Liên kết mang giờ của sự kiện để kho chỉ đọc vài granule. Nếu điều kiện giờ không đi vào khoá chính thì số dòng đọc
// bằng cả bảng, và bài này đỏ.
func TestEvent_ReadsOnlyItsHour(t *testing.T) {
	t.Parallel()
	const hours, perHour = 100, 2000
	db := chtest.Database(t)
	ins, err := chquery.OpenInserter(chtest.Config(db, "siem_writer"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ins.Close() })
	n := hours * perHour
	ids, sources, times, expires := make([]string, n), make([]string, n), make([]time.Time, n), make([]time.Time, n)
	for i := range ids {
		b := make([]byte, 16)
		_, _ = rand.Read(b) // crypto/rand.Read không bao giờ trả lỗi
		ids[i], sources[i] = string(b), "bastion"
		times[i] = base.Add(-time.Duration(i/perHour) * time.Hour).Add(time.Duration(i%perHour) * time.Second)
		expires[i] = base.Add(72 * time.Hour)
	}
	err = ins.Insert(t.Context(), "events", "bulk-"+strconv.Itoa(n), []chquery.Column{
		{Name: "event_id", Values: ids},
		{Name: "time", Values: times},
		{Name: "received_at", Values: times},
		{Name: "expires_at", Values: expires},
		{Name: "source_id", Values: sources},
	})
	if err != nil {
		t.Fatal(err)
	}
	events := reader(t, chtest.Config(db, "siem_reader"))

	var read atomic.Uint64
	ctx := chquery.WithProgress(t.Context(), func(rows, _ uint64) { read.Add(rows) })
	const which = 57*perHour + 1234 // một dòng ở giữa bảng
	_, found, err := events.Event(ctx, times[which], hexOf(ids[which]), query.AllSources())
	if err != nil || !found {
		t.Fatalf("Event: found=%v err=%v", found, err)
	}
	// Một granule là 8192 dòng; sự kiện nằm gọn trong một, hai granule của giờ nó. Thiếu điều kiện toStartOfHour thì
	// kho đọc hơn 50.000 dòng.
	if got := read.Load(); got == 0 || got > 2*8192 {
		t.Errorf("kho đọc %d trong %d dòng để lấy một sự kiện", got, n)
	}
}

// hexOf đổi event_id 16 byte thô thành dạng hex mà kho và địa chỉ trang dùng.
func hexOf(raw string) string { return hex.EncodeToString([]byte(raw)) }
