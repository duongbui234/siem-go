//go:build integration

package row_test

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/sink/row"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// Mọi trường của sự kiện tới đúng cột của nó. Mỗi trường mang một giá trị riêng, nên hai cột cùng
// kiểu bị đổi chỗ (src_ip và dst_ip, received_at và expires_at) làm test đỏ; đọc lại bằng toString của
// ClickHouse nên giá trị mong đợi không đi qua mã đang kiểm.
func TestColumns_RoundTrip(t *testing.T) {
	t.Parallel()
	db := chtest.Database(t)
	ins, err := chquery.OpenInserter(chtest.Config(db, "siem_writer"))
	if err != nil {
		t.Fatalf("OpenInserter: %v", err)
	}
	defer func() { _ = ins.Close() }()

	ev := event()
	ev.OcsfVersion, ev.Parser, ev.ParserVersion = "1.8.0", "sshd", "2"
	ev.ParseError, ev.UnmappedJson = "syntax", `{"a":1}`
	ev.Truncated, ev.OriginalSize = true, 400_000
	dst := netip.MustParseAddr("2001:db8::9").As16()
	ev.Columns = &eventv1.Columns{
		UserName: "root", SrcIp: ev.GetColumns().GetSrcIp(), SrcPort: 52144, DstIp: dst[:], DstPort: 22,
		DeviceHostname: "web-01", ProcessName: "sshd", ProcessCmdLine: "sshd -D", HttpUrl: "http://x/", HttpStatus: 404,
		DnsQuery:   "example.org",
		SrcCountry: "VN", SrcCity: "Quy Nhon", SrcAsn: 45899, SrcAsOrg: "VNPT Corp", SrcLat: proto.Float32(13.5), SrcLon: proto.Float32(0),
		DstCountry: "US", DstCity: "Mountain View", DstAsn: 15169, DstAsOrg: "Google LLC", DstLat: proto.Float32(-37.25), DstLon: proto.Float32(122.5),
		GeoVersion: "dbip-2026-12",
		FileSha256: strings.Repeat("9f", 32),
	}
	bare := event() // Base Event: không cột trích
	bare.EventId = []byte("fedcba9876543210")
	bare.Columns, bare.TimeSuspect = nil, false
	// Dòng thứ hai là tín hiệu do jobs ghi: nguồn "findings", kèm nguồn của những sự kiện làm nên nó.
	bare.SourceId, bare.SourceAuth = "findings", ingestv1.SourceAuth_SOURCE_AUTH_INTERNAL
	bare.OriginSourceIds = []string{"web01", "bastion"}
	bare.ReceivedAt = timestamppb.New(received.Add(1e6))

	var rows []row.Row
	for _, e := range []*eventv1.NormalizedEvent{ev, bare} {
		r, err := row.Decode(encode(t, e), at, testkit.InstallGate())
		if err != nil {
			t.Fatalf("Decode: %v", err)
		}
		rows = append(rows, r)
	}
	if err := ins.Insert(t.Context(), row.Table, "token", row.Columns(rows)); err != nil {
		t.Fatalf("Insert: %v", err)
	}

	want := map[string][2]string{
		"event_id":          {"0123456789abcdef", "fedcba9876543210"},
		"source_id":         {"web01", "findings"},
		"source_auth":       {"mtls", "internal"},
		"origin_source_ids": {"[]", "['web01','bastion']"},
		"time":              {"2026-12-22 08:00:00.250", "2026-12-22 08:00:00.250"},
		"received_at":       {"2026-12-22 08:00:01.250", "2026-12-22 08:00:01.251"},
		"class_uid":         {"3002", "3002"}, "category_uid": {"3", "3"}, "activity_id": {"1", "1"}, "type_uid": {"300201", "300201"},
		"severity_id": {"1", "1"}, "status_id": {"99", "99"},
		"ocsf_version": {"1.8.0", ""}, "parser": {"sshd", ""}, "parser_version": {"2", ""},
		"storage_class": {"2", "2"},
		"expires_at":    {"2027-01-21 08:00:01", "2027-01-21 08:00:01"},
		"user_name":     {"root", ""},
		"src_ip":        {"::ffff:203.0.113.7", "::"}, "src_port": {"52144", "0"},
		"dst_ip": {"2001:db8::9", "::"}, "dst_port": {"22", "0"},
		"device_hostname": {"web-01", ""}, "process_name": {"sshd", ""}, "process_cmd_line": {"sshd -D", ""},
		"http_url": {"http://x/", ""}, "http_status": {"404", "0"}, "dns_query": {"example.org", ""},
		"src_country": {"VN", ""}, "time_suspect": {"1", "0"},
		"src_city": {"Quy Nhon", ""}, "src_asn": {"45899", "0"}, "src_as_org": {"VNPT Corp", ""},
		"src_lat": {"13.5", `\N`}, "src_lon": {"0", `\N`}, // toạ độ thiếu là NULL, khác điểm 0
		"dst_country": {"US", ""}, "dst_city": {"Mountain View", ""}, "dst_asn": {"15169", "0"}, "dst_as_org": {"Google LLC", ""},
		"dst_lat": {"-37.25", `\N`}, "dst_lon": {"122.5", `\N`}, "geo_version": {"dbip-2026-12", ""},
		"parse_error": {"syntax", ""}, "raw_data": {"Failed password for root", "Failed password for root"},
		"ocsf_json": {`{"class_uid":3002}`, `{"class_uid":3002}`}, "unmapped_json": {`{"a":1}`, ""},
		"truncated": {"1", "0"}, "original_size": {"400000", "0"},
		"topic_id":  {"abcd0000-0000-0000-0000-000000000000", "abcd0000-0000-0000-0000-000000000000"},
		"partition": {"7", "7"}, "offset": {"1234", "1234"},
		"file_sha256": {strings.Repeat("9f", 32), ""},
	}
	search, err := chquery.Open(t.Context(), chtest.Config(db, "siem_reader"))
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
		t.Errorf("cột của bảng events (-bảng +Columns):\n%s", diff)
	}

	for i, id := range []string{"0123456789abcdef", "fedcba9876543210"} {
		exprs := make([]string, len(names))
		for n, name := range names {
			exprs[n] = "ifNull(toString(" + name + "), '\\\\N')" // NULL đọc ra là \N
		}
		sql := "SELECT [" + strings.Join(exprs, ", ") + "] FROM events WHERE event_id = {id:String}"
		got := map[string]string{}
		var params chquery.Params
		params.String("id", id)
		for n, v := range one(t, search, sql, &params) {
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
func one(t *testing.T, c *chquery.Client, sql string, p *chquery.Params) []string {
	t.Helper()
	rows, err := c.Query(t.Context(), sql, p)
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
	return one(t, c, "SELECT arrayMap(x -> x.2, arraySort(groupArray((position, name)))) FROM system.columns "+
		"WHERE database = currentDatabase() AND table = 'events' AND name != 'ingest_time'", nil)
}
