//go:build integration

package storage_test

import (
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// copyOf là một dòng của bảng events chèn thẳng, chỉ những cột mà việc tìm bản trùng đọc. Ba mốc tính lệch so với base.
type copyOf struct {
	event  int           // cùng số là cùng event_id
	at     time.Duration // giờ sự kiện
	ingest time.Duration // kho nhận dòng lúc nào
	noTime bool          // dòng log không ghi giờ: received_at bằng giờ sự kiện
}

// insertCopies chèn các dòng bằng tài khoản quản trị, để test đặt được cả ingest_time.
func insertCopies(t *testing.T, db string, rows []copyOf) {
	t.Helper()
	const layout = "2006-01-02 15:04:05.000"
	values := make([]string, len(rows))
	for i, r := range rows {
		at, ingest := base.Add(r.at), base.Add(r.ingest)
		received := ingest
		if r.noTime {
			received = at
		}
		values[i] = "(reinterpretAsFixedString(toUInt128(" + strconv.Itoa(r.event) + ")), '" + at.Format(layout) + "', '" +
			received.Format(layout) + "', '" + ingest.Format(layout) + "', now() + INTERVAL 3 DAY, 'bastion')"
	}
	// Câu của test, mọi mảnh do test đặt: không có giá trị người dùng nào để tiêm.
	testkit.ClickHouseExec(t, "INSERT INTO "+db+".events (event_id, time, received_at, ingest_time, expires_at, source_id) VALUES "+
		strings.Join(values, ", "))
}

// Sau một lượt, mọi cặp dòng cùng event_id mà một bên mới nhận phải có giờ của CẢ HAI trong danh sách: thiếu một giờ thì
// đường đếm nhanh đếm thừa (INV-11). Ngoại lệ duy nhất là dòng không ghi giờ, đường đó không bao giờ đếm thẳng.
func TestDuplicateHours_INV11(t *testing.T) {
	t.Parallel()
	const h = time.Hour
	// Giờ do người gửi log viết nên có thể là bất cứ gì. toStartOfHour chặn giờ trước 1970 về 1970, và giờ được đánh dấu
	// cũng là giờ bị chặn đó, đúng như câu đếm nhanh sẽ tính.
	old := time.Date(1960, 5, 1, 0, 0, 0, 0, time.UTC).Sub(base)
	epoch := time.Unix(0, 0).Sub(base)
	for name, tc := range map[string]struct {
		rows  []copyOf
		since time.Duration // xét dòng kho nhận từ base+since
		want  []time.Duration
	}{
		"không trùng": {
			rows: []copyOf{{event: 1, at: -2 * h}, {event: 2, at: -2 * h}, {event: 3, at: -h}}, since: -24 * h,
		},
		"trùng trong một giờ": {
			rows: []copyOf{{event: 1, at: -2 * h}, {event: 1, at: -2 * h}, {event: 2, at: -5 * h}}, since: -24 * h,
			want: []time.Duration{-2 * h},
		},
		"trùng vắt hai giờ": {
			rows: []copyOf{{event: 1, at: -h - time.Millisecond}, {event: 1, at: -h}}, since: -24 * h,
			want: []time.Duration{-2 * h, -h},
		},
		"bản sau tới sau lượt xét trước": {
			rows: []copyOf{{event: 1, at: -30 * h, ingest: -30 * h}, {event: 1, at: -30 * h}}, since: -h,
			want: []time.Duration{-30 * h},
		},
		"cả hai bản đã xét ở lượt trước": {
			rows: []copyOf{{event: 1, at: -30 * h, ingest: -30 * h}, {event: 1, at: -30 * h, ingest: -29 * h}}, since: -h,
		},
		"gửi lại sau ba ngày": {
			rows: []copyOf{{event: 1, at: -72 * h, ingest: -72 * h}, {event: 1, at: -72 * h}}, since: -h,
			want: []time.Duration{-72 * h},
		},
		"parser mới đọc múi giờ khác": {
			rows: []copyOf{{event: 1, at: -20 * h, ingest: -20 * h}, {event: 1, at: -h}}, since: -h,
			want: []time.Duration{-20 * h, -h},
		},
		"giờ trước 1970": {
			rows: []copyOf{{event: 1, at: old}, {event: 1, at: old}}, since: -h,
			want: []time.Duration{epoch},
		},
		// Bản đầu parser không đọc được giờ nên lấy giờ nhận; bản gửi lại đọc được giờ cũ hơn nhiều, là dòng tới muộn.
		"bản gửi lại đọc được giờ cũ": {
			rows: []copyOf{{event: 1, at: -48 * h, ingest: -48 * h, noTime: true}, {event: 1, at: -120 * h}}, since: -h,
			want: []time.Duration{-120 * h, -48 * h},
		},
		"không ghi giờ, hai bản cách một giờ": {
			rows: []copyOf{{event: 1, at: -3 * h, ingest: -3 * h, noTime: true}, {event: 1, at: -2 * h, ingest: -2 * h, noTime: true}}, since: -24 * h,
			want: []time.Duration{-3 * h, -2 * h},
		},
		// Ngoài cửa sổ nên không tìm thấy. Đúng ý: dòng không ghi giờ luôn đi phần bỏ trùng của câu tìm (LLD 08 mục 3.9).
		"không ghi giờ, hai bản cách ba ngày": {
			rows: []copyOf{{event: 1, at: -72 * h, ingest: -72 * h, noTime: true}, {event: 1, at: -h, ingest: -h, noTime: true}}, since: -2 * h,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			db := chtest.Database(t)
			insertCopies(t, db, tc.rows)
			events := reader(t, chtest.Config(db, "siem_reader"))
			before, err := events.Now(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			hours, until, err := events.DuplicateHours(t.Context(), base.Add(tc.since))
			if err != nil {
				t.Fatalf("DuplicateHours: %v", err)
			}
			if until.Before(before) {
				t.Errorf("until = %v, trước giờ kho lúc gọi %v", until, before)
			}
			var want []time.Time
			for _, d := range tc.want {
				want = append(want, base.Add(d).Truncate(time.Hour))
			}
			if diff := cmp.Diff(want, hours, cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("giờ có trùng (-muốn +được):\n%s", diff)
			}
			if !slices.IsSortedFunc(hours, time.Time.Compare) {
				t.Errorf("giờ chưa xếp: %v", hours)
			}
		})
	}
}

// Kho không trả lời thì không có giờ nào và không có mốc mới: người gọi giữ mốc cũ, giờ đó ở lại "chưa xét".
func TestDuplicateHours_StoreDown(t *testing.T) {
	t.Parallel()
	db := chtest.Database(t)
	cfg := chtest.Config(db, "siem_reader")
	events := reader(t, cfg)
	testkit.ClickHouseExec(t, "DROP TABLE "+db+".events SYNC")
	hours, until, err := events.DuplicateHours(t.Context(), base)
	if err == nil || hours != nil || !until.IsZero() {
		t.Errorf("DuplicateHours = %v, %v, %v; muốn lỗi và không có gì", hours, until, err)
	}
}
