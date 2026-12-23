//go:build integration

package row_test

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/sink/row"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
	"github.com/duongbui234/siem-go/internal/tenant/tenanttest"
)

// Mọi trường của sự kiện tới đúng cột của nó. Mỗi trường mang một giá trị riêng, nên hai cột cùng
// kiểu bị đổi chỗ (src_ip và dst_ip, cold_at và expires_at) làm test đỏ; đọc lại bằng toString của
// ClickHouse nên giá trị mong đợi không đi qua mã đang kiểm.
func TestColumns_RoundTrip(t *testing.T) {
	t.Parallel()
	db := chtest.Database(t)
	ins, err := chquery.OpenInserter(chtest.Config(db, "siem_sink"))
	if err != nil {
		t.Fatalf("OpenInserter: %v", err)
	}
	defer func() { _ = ins.Close() }()

	ev := event()
	ev.OcsfVersion, ev.Parser, ev.ParserVersion = "1.8.0", "sshd", "2"
	ev.ParseError, ev.UnmappedJson = "syntax", `{"a":1}`
	dst := netip.MustParseAddr("2001:db8::9").As16()
	ev.Columns = &eventv1.Columns{
		UserName: "root", SrcIp: ev.GetColumns().GetSrcIp(), SrcPort: 52144, DstIp: dst[:], DstPort: 22,
		DeviceHostname: "web-01", ProcessName: "sshd", ProcessCmdLine: "sshd -D", HttpUrl: "http://x/", HttpStatus: 404,
		DnsQuery: "example.org", SrcCountry: "VN",
	}
	bare := event() // Base Event: không cột trích, không nhãn IoC
	bare.EventId = []byte("fedcba9876543210")
	bare.Columns, bare.IocLabels, bare.TimeSuspect = nil, nil, false
	bare.ReceivedAt = timestamppb.New(received.Add(1e6))

	var rows []row.Row
	for _, e := range []*eventv1.NormalizedEvent{ev, bare} {
		r, err := row.Decode([]byte("acme|web01"), encode(t, e), testkit.InstallGate())
		if err != nil {
			t.Fatalf("Decode: %v", err)
		}
		rows = append(rows, r)
	}
	if err := ins.Insert(t.Context(), row.Table, "token", row.Columns(rows)); err != nil {
		t.Fatalf("Insert: %v", err)
	}

	want := map[string][2]string{
		"tenant_id": {"acme", "acme"}, "source_id": {"web01", "web01"},
		"event_id":          {"0123456789abcdef", "fedcba9876543210"},
		"ingest_attempt_id": {"0193e6a0-0000-7000-8000-000000000001", "0193e6a0-0000-7000-8000-000000000001"},
		"time":              {"2026-12-22 08:00:00.250", "2026-12-22 08:00:00.250"},
		"received_at":       {"2026-12-22 08:00:01.250", "2026-12-22 08:00:01.251"},
		"class_uid":         {"3002", "3002"}, "category_uid": {"3", "3"}, "activity_id": {"1", "1"}, "type_uid": {"300201", "300201"},
		"severity_id": {"1", "1"}, "status_id": {"99", "99"},
		"ocsf_version": {"1.8.0", ""}, "parser": {"sshd", ""}, "parser_version": {"2", ""},
		"storage_class": {"2", "2"},
		"cold_at":       {"2026-12-29 08:00:01", "2026-12-29 08:00:01"},
		"expires_at":    {"2027-01-21 08:00:01", "2027-01-21 08:00:01"},
		"user_name":     {"root", ""},
		"src_ip":        {"::ffff:203.0.113.7", "::"}, "src_port": {"52144", "0"},
		"dst_ip": {"2001:db8::9", "::"}, "dst_port": {"22", "0"},
		"device_hostname": {"web-01", ""}, "process_name": {"sshd", ""}, "process_cmd_line": {"sshd -D", ""},
		"http_url": {"http://x/", ""}, "http_status": {"404", "0"}, "dns_query": {"example.org", ""},
		"src_country": {"VN", ""}, "ioc_labels": {"['tor']", "[]"}, "time_suspect": {"1", "0"},
		"parse_error": {"syntax", ""}, "raw_data": {"Failed password for root", "Failed password for root"},
		"ocsf_json": {`{"class_uid":3002}`, `{"class_uid":3002}`}, "unmapped_json": {`{"a":1}`, ""},
	}
	search, err := chquery.Open(t.Context(), chtest.Config(db, "siem_search"))
	if err != nil {
		t.Fatalf("chquery.Open: %v", err)
	}
	defer func() { _ = search.Close() }()

	// Bảng có thêm cột mà Columns quên thì cột đó im lặng nhận giá trị mặc định: so với danh sách
	// cột thật của bảng.
	var names []string
	for _, c := range row.Columns(rows) {
		names = append(names, c.Name)
	}
	if diff := cmp.Diff(tableColumns(t, search), names); diff != "" {
		t.Errorf("cột của events_raw_local (-bảng +Columns):\n%s", diff)
	}

	for i, id := range []string{"0123456789abcdef", "fedcba9876543210"} {
		exprs := make([]string, len(names))
		for n, name := range names {
			exprs[n] = "toString(" + name + ")"
		}
		sql := "SELECT [" + strings.Join(exprs, ", ") + "] FROM events WHERE tenant_id = {tenant:String} AND event_id = {id:String}"
		got := map[string]string{}
		for n, v := range one(t, search, sql, chquery.Params{"id": id}) {
			got[names[n]] = v
		}
		wantRow := map[string]string{}
		for name, v := range want {
			wantRow[name] = v[i]
		}
		if diff := cmp.Diff(wantRow, got); diff != "" {
			t.Errorf("dòng %s đọc lại (-muốn +nhận):\n%s", id, diff)
		}
	}
}

// one trả mảng chuỗi ở cột duy nhất của dòng duy nhất.
func one(t *testing.T, c *chquery.Client, sql string, p chquery.Params) []string {
	t.Helper()
	rows, err := c.Query(t.Context(), tenanttest.New(t, "acme"), sql, p)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	if !rows.Next() {
		t.Fatalf("không có dòng nào: %v", rows.Err())
	}
	if err := rows.Scan(&out); err != nil {
		t.Fatalf("Scan: %v", err)
	}
	return out
}

func tableColumns(t *testing.T, c *chquery.Client) []string {
	t.Helper()
	// {tenant:String} chỉ để qua kiểm của chquery: system.columns không có tenant.
	return one(t, c, "SELECT arrayMap(x -> x.2, arraySort(groupArray((position, name)))) FROM system.columns "+
		"WHERE database = currentDatabase() AND table = 'events_local' AND name != 'ingest_time' AND {tenant:String} != ''", nil)
}
