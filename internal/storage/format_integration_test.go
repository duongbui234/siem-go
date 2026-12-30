//go:build integration

package storage_test

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	gocmp "github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/storage"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// TestFormatCounts: từng số mà việc báo đổi định dạng đếm, trên ClickHouse thật (LLD 11e mục 3). Trường cốt lõi ở cột, ở
// ocsf_json và ở unmapped_json đều được đếm, chỉ trên dòng có lớp hay có lỗi; giờ lệch đọc giờ ghi trong log dù nó đã bị
// thay; khoá unmapped chỉ về dưới dạng số băm; dòng ngoài khoảng không được đếm.
func TestFormatCounts(t *testing.T) {
	t.Parallel()
	db := chtest.Database(t)
	e := reader(t, chtest.Config(db, "siem_reader"))
	from := time.Now().UTC().Truncate(time.Hour)
	to := from.Add(5 * time.Minute)
	// at viết một giờ thành hằng của ClickHouse, lệch off so với giờ nhận chung.
	at := func(off time.Duration) string { return "'" + from.Add(off).Format("2006-01-02 15:04:05.000") + "'" }
	type row struct {
		source, parseError, src, ocsf, unmapped string
		ingest, logged                          time.Duration
		class                                   int
		suspect                                 bool
		status                                  int
	}
	rows := []row{
		{source: "web", class: 4002, src: "::ffff:10.0.0.1", status: 200, ocsf: `{"http_request":{"http_method":"GET"}}`, unmapped: `{"a":"1"}`},
		{source: "web", class: 4002, status: 200, unmapped: `{"a":"2"}`},
		{source: "web", parseError: "syntax", unmapped: `{"b":"x","a":"3"}`},
		{source: "web", src: "::ffff:10.0.0.4"}, // đọc được mà chưa có lớp: không được đòi trường nào
		// Giờ trong log sai quá mức nên time đã bị thay bằng giờ nhận: độ lệch nằm ở original_time.
		{source: "web", class: 4002, src: "::ffff:10.0.0.5", suspect: true, ocsf: `{"metadata":{"original_time":"` +
			from.Add(7*time.Hour).Format(time.RFC3339Nano) + `"},"process":{"file":{"path":"/bin/sh"}}}`},
		{source: "web", class: 4002, src: "::ffff:10.0.0.6", logged: 7 * time.Hour},
		{source: "web", class: 4002, src: "::ffff:10.0.0.7", logged: -31 * time.Minute},
		{source: "web", class: 4002, logged: -29 * time.Minute},
		{source: "web", class: 4002, ingest: -time.Second}, // trước khoảng
		{source: "web", class: 4002, ingest: 5 * time.Minute},
		{source: "db", class: 6003},
	}
	values := make([]string, len(rows))
	for i, r := range rows {
		suspect := 0
		if r.suspect {
			suspect = 1
		}
		text := func(v string) string { return "'" + v + "'" }
		values[i] = "(" + strings.Join([]string{
			text(r.source), at(r.logged), at(0), at(r.ingest), "now() + 864000", strconv.Itoa(r.class), text(r.parseError),
			strconv.Itoa(suspect), text(cmp.Or(r.src, "::")), strconv.Itoa(r.status), text(r.ocsf), text(r.unmapped),
		}, ", ") + ")"
	}
	testkit.ClickHouseExec(t, "INSERT INTO "+db+".events (source_id, time, received_at, ingest_time, expires_at, class_uid, parse_error, time_suspect, src_ip, http_status, ocsf_json, unmapped_json) VALUES "+strings.Join(values, ", "))
	// hash trả số băm của một tên khoá, do chính kho tính.
	hash := func(key string) int64 {
		n, err := strconv.ParseInt(strings.TrimSpace(testkit.ClickHouseExec(t, "SELECT reinterpretAsInt64(cityHash64('"+key+"'))")), 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	ab := []int64{hash("a"), hash("b")}
	slices.Sort(ab)

	core := []string{"src_endpoint.ip", "http_response.code", "http_request.http_method", "unmapped.a", "process.file.path"}
	got, err := e.FormatCounts(t.Context(), from, to, core, 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	want := []storage.FormatCount{
		{Source: "db", Events: 1, Expected: 1, Classified: 1, Core: []uint64{0, 0, 0, 0, 0}},
		{
			Source: "web", Events: 8, Unparsed: 1, Expected: 7, Classified: 6, Skewed: 3, SkewMedian: 7 * 3600,
			Core:   []uint64{4, 2, 1, 3, 1},
			Shapes: []storage.KeyShape{{Keys: []int64{hash("a")}, Events: 2}, {Keys: ab, Events: 1}},
		},
	}
	if diff := gocmp.Diff(want, got, cmpopts.EquateEmpty()); diff != "" {
		t.Errorf("FormatCounts (-muốn +được):\n%s", diff)
	}
	// Không parser nào khai core thì câu vẫn chạy.
	got, err = e.FormatCounts(t.Context(), from, to, nil, 30*time.Minute)
	if err != nil || len(got) != 2 || len(got[1].Core) != 0 {
		t.Errorf("không có core: %+v, %v", got, err)
	}
}
