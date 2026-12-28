//go:build integration

package storage_test

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/storage"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// Seam: storage.Events trên ClickHouse thật của lab, qua query.Run như người dùng gặp.

// event là một dòng bảng events của test: chỉ những cột mà ngôn ngữ truy vấn đọc.
type event struct {
	n                  byte // số thứ tự; event_id là 16 byte bắt đầu bằng n, giờ là base + n giây
	user, host, source string
	src                string // "" là thiếu
	port               uint16
	class              uint32
	status             uint8
	raw                string
	dns, unmapped      string   // dns_query và unmapped_json, chỉ phép so của ticket 18 đọc
	origin             []string // origin_source_ids; chỉ dòng tín hiệu (nguồn findings) có
}

// base là giờ của sự kiện số 0, gần hiện tại để TTL không xoá dòng của test.
var base = time.Now().UTC().Truncate(time.Hour)

// window chứa mọi sự kiện của test.
var window = query.TimeRange{From: base, To: base.Add(time.Hour)}

// id là event_id của sự kiện số n, dạng hex như query trả.
func id(n byte) string { return hex.EncodeToString([]byte{n}) + strings.Repeat("0", 30) }

// kho dựng database riêng, ghi events vào bằng tài khoản ghi và trả bộ đọc dùng tài khoản đọc.
func kho(t *testing.T, events []event) (string, *storage.Events) {
	t.Helper()
	db := chtest.Database(t)
	insert(t, db, events)
	return db, reader(t, chtest.Config(db, "siem_reader"))
}

// reader mở client đọc theo cfg và đóng khi test xong.
func reader(t *testing.T, cfg chquery.Config) *storage.Events {
	t.Helper()
	client, err := chquery.Open(t.Context(), cfg)
	if err != nil {
		t.Fatalf("chquery.Open: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return storage.NewEvents(client)
}

// insert ghi events theo đúng đường event-sink ghi (Inserter theo cột).
func insert(t *testing.T, db string, events []event) {
	t.Helper()
	if len(events) == 0 {
		return
	}
	ins, err := chquery.OpenInserter(chtest.Config(db, "siem_writer"))
	if err != nil {
		t.Fatalf("OpenInserter: %v", err)
	}
	defer func() { _ = ins.Close() }()
	n := len(events)
	var (
		ids, users, hosts, sources, raws = make([]string, n), make([]string, n), make([]string, n), make([]string, n), make([]string, n)
		times, expires                   = make([]time.Time, n), make([]time.Time, n)
		srcs, dns, unmapped              = make([]string, n), make([]string, n), make([]string, n)
		ports                            = make([]uint16, n)
		classes                          = make([]uint32, n)
		statuses                         = make([]uint8, n)
		origins                          = make([][]string, n)
	)
	for i, e := range events {
		origins[i] = e.origin
		b := make([]byte, 16)
		b[0] = e.n
		ids[i], users[i], hosts[i], raws[i] = string(b), e.user, e.host, e.raw
		sources[i] = e.source
		if sources[i] == "" {
			sources[i] = "bastion"
		}
		times[i], expires[i] = base.Add(time.Duration(e.n)*time.Second), base.Add(72*time.Hour)
		if srcs[i] = e.src; srcs[i] == "" {
			srcs[i] = "::"
		}
		ports[i], classes[i], statuses[i] = e.port, e.class, e.status
		dns[i], unmapped[i] = e.dns, e.unmapped
	}
	err = ins.Insert(t.Context(), "events", "seed-"+strconv.Itoa(n), []chquery.Column{
		{Name: "event_id", Values: ids},
		{Name: "time", Values: times},
		{Name: "received_at", Values: times},
		{Name: "expires_at", Values: expires},
		{Name: "source_id", Values: sources},
		{Name: "user_name", Values: users},
		{Name: "device_hostname", Values: hosts},
		{Name: "raw_data", Values: raws},
		{Name: "src_ip", Values: srcs},
		{Name: "src_port", Values: ports},
		{Name: "class_uid", Values: classes},
		{Name: "status_id", Values: statuses},
		{Name: "dns_query", Values: dns},
		{Name: "unmapped_json", Values: unmapped},
		{Name: "origin_source_ids", Values: origins},
	})
	if err != nil {
		t.Fatalf("Insert: %v", err)
	}
}

// run chạy câu src trên events trong window, chỉ đường quét.
func run(t *testing.T, events *storage.Events, src string) (query.Table, error) {
	t.Helper()
	p, err := query.Compile(src)
	if err != nil {
		t.Fatalf("Compile(%q): %v", src, err)
	}
	return query.Run(t.Context(), query.Store{Scanner: events}, p, window, query.AllSources(), query.DefaultLimits())
}

// Mỗi câu trên kho thật ra đúng tập sự kiện mà ngữ nghĩa nói, gồm trường thiếu, IPv4 bọc IPv6, gập
// hoa thường, "007", và những câu chỉ đẩy được một phần (INV-08).
func TestScan_Semantics_INV08(t *testing.T) {
	t.Parallel()
	_, events := kho(t, []event{
		{n: 1, user: "root", host: "web-01", src: "45.9.1.2", port: 22, class: 3002, status: 2},
		{n: 2, user: "Root", host: "db-01", src: "2001:db8::1", port: 51234, class: 3002, status: 1},
		{n: 3, user: "007", host: "Đặng", class: 3002, status: 2},
		{n: 4, user: "", host: "web-01", src: "10.0.0.7", class: 1007},
		{n: 5, user: "admin", host: "web-01", src: "45.9.1.2", port: 80, class: 3002, status: 2, source: "web-01"},
	})
	for src, want := range map[string][]byte{
		"*":                                     {5, 4, 3, 2, 1},
		"user.name=ROOT":                        {2, 1},
		"user.name!=root":                       {5, 4, 3},
		`user.name=""`:                          {4},
		"user.name=7":                           {3},
		"NOT user.name=7":                       {5, 4, 2, 1},
		`device.hostname="đặng"`:                nil,
		"device.hostname=Đặng":                  {3},
		"src_endpoint.ip=::ffff:45.9.1.2":       {5, 1},
		"src_endpoint.ip=2001:DB8::1":           {2},
		`src_endpoint.ip=""`:                    {3},
		"src_endpoint.port<1024":                {5, 1},
		"NOT src_endpoint.port<1024":            {4, 3, 2},
		`src_endpoint.port=""`:                  {4, 3},
		"src_endpoint.port!=22":                 {5, 4, 3, 2},
		"class_uid=3002 status_id>=2":           {5, 3, 1},
		"source_id=web-01 OR event_id=" + id(1): {5, 1},
		// OR có một nhánh không đẩy được: tham số đã tạo mà không dùng, máy chủ vẫn phải nhận câu.
		"status_id=2 (class_uid=1007 OR user.name=7)":    {3},
		"(class_uid=3002 user.name=7) OR class_uid=1007": {4, 3},
	} {
		got, err := run(t, events, src)
		if err != nil {
			t.Errorf("%q: %v", src, err)
			continue
		}
		var ids []string
		for _, r := range got.Rows {
			ids = append(ids, r[1])
		}
		var wantIDs []string
		for _, n := range want {
			wantIDs = append(wantIDs, id(n))
		}
		if diff := cmp.Diff(wantIDs, ids); diff != "" {
			t.Errorf("%q (-muốn +được):\n%s", src, diff)
		}
	}
}

// Hàng đọc lên đúng hợp đồng của query.Row: địa chỉ IPv4 không còn vỏ IPv6, trường thiếu là rỗng.
func TestScan_RowValues(t *testing.T) {
	t.Parallel()
	_, events := kho(t, []event{
		{n: 1, user: "root", src: "45.9.1.2", port: 22, class: 3002, status: 2, raw: "a\x00b\tc"},
		{n: 2},
	})
	p, err := query.Compile("*")
	if err != nil {
		t.Fatal(err)
	}
	fields := []query.Field{query.FieldClassUID, query.FieldStatusID, query.FieldSrcPort, query.FieldSrcIP, query.FieldUserName, query.FieldRawData, query.FieldEventID}
	var got []query.Row
	for r, err := range events.Scan(t.Context(), query.ScanPlan{Filter: p.Filter, Range: window, Sources: query.AllSources(), Fields: fields}) {
		if err != nil {
			t.Fatalf("Scan: %v", err)
		}
		got = append(got, r)
	}
	row := func(n byte, set map[query.Field]string) query.Row {
		r := query.Row{Time: base.Add(time.Duration(n) * time.Second)}
		r.Values[query.FieldEventID] = id(n)
		for f, v := range set {
			r.Values[f] = v
		}
		return r
	}
	want := []query.Row{
		row(2, map[query.Field]string{query.FieldClassUID: "0", query.FieldStatusID: "0"}),
		row(1, map[query.Field]string{
			query.FieldClassUID: "3002", query.FieldStatusID: "2", query.FieldSrcPort: "22",
			query.FieldSrcIP: "45.9.1.2", query.FieldUserName: "root", query.FieldRawData: "a\x00b\tc",
		}),
	}
	// Phần không xuất của Row (trường động, log đã hạ chữ) chỉ query điền; kho không đụng tới.
	if diff := cmp.Diff(want, got, cmpopts.IgnoreUnexported(query.Row{})); diff != "" {
		t.Errorf("Scan (-muốn +được):\n%s", diff)
	}
}

// Mọi byte trong hằng chuỗi đến ClickHouse nguyên vẹn: kho phải trả ĐÚNG dòng mang giá trị đó. Gửi
// tham số không thoát thì "a\b" đổi nghĩa mà không lỗi, còn tab làm câu lỗi 457 (INV-08, T-08). Đếm
// dòng kho trả, trước khi Go lọc: Go không thể thêm dòng mà kho đã bỏ sót.
func TestFilter_ParamEscaping_INV08(t *testing.T) {
	t.Parallel()
	values := []string{
		"", "'", `"`, `\`, `a\b`, `a\\b`, `a\'`, "tab\there", "line\nbreak", "cr\rhere", "nul\x00byte",
		"esc\x1b[2J", "bad\xff\xfeutf8", "Đặng Văn", "%_", "{p0:String}", `\N`, "' OR 1=1 --",
	}
	rows := make([]event, len(values))
	for i, v := range values {
		rows[i] = event{n: byte(i + 1), user: v} //nolint:gosec // G115: ít hơn 255 giá trị
	}
	_, events := kho(t, rows)
	quote := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	for i, v := range values {
		src := `user.name="` + quote.Replace(v) + `"`
		p, err := query.Compile(src)
		if err != nil {
			t.Errorf("Compile(%q): %v", src, err)
			continue
		}
		var got []string
		for r, err := range events.Scan(t.Context(), query.ScanPlan{Filter: p.Filter, Range: window, Sources: query.AllSources(), Fields: []query.Field{query.FieldUserName, query.FieldEventID}}) {
			if err != nil {
				t.Errorf("Scan(%q): %v", src, err)
				break
			}
			got = append(got, r.Values[query.FieldEventID])
		}
		if diff := cmp.Diff([]string{id(byte(i + 1))}, got); diff != "" { //nolint:gosec // G115: như trên
			t.Errorf("user.name=%q (-muốn +được):\n%s", v, diff)
		}
	}
}

// Đường quét không bị trần 200.000 dòng của hồ sơ tài khoản đọc: trần của nó là ScanRows. Và dừng
// giữa chừng nhiều lần không làm cạn kết nối.
func TestScan_BeyondResultRows_INV10(t *testing.T) {
	t.Parallel()
	const n = 250_000
	db, events := kho(t, nil)
	// Câu của test, mọi mảnh do test đặt: không có giá trị người dùng nào để tiêm.
	at := base.Add(time.Second).Format("2006-01-02 15:04:05")
	testkit.ClickHouseExec(t, "INSERT INTO "+db+".events (event_id, time, received_at, expires_at, user_name)"+
		" SELECT reinterpretAsFixedString(toUInt128(number + 1)), toDateTime64('"+at+"', 3, 'UTC'), now64(3), now() + INTERVAL 3 DAY, '007'"+
		" FROM numbers("+strconv.Itoa(n)+")")

	// "007" khớp 7 chỉ bằng Go, nên cả 250.000 dòng phải đi qua.
	got, err := run(t, events, "user.name=7 | stats count")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got.Rows[0][0] != strconv.Itoa(n) || got.Path != query.PathGo {
		t.Errorf("Run = %v (đường %s), muốn %d qua Go", got.Rows, got.Path, n)
	}

	for range 25 {
		list, err := run(t, events, "user.name=7")
		if err != nil {
			t.Fatalf("Run danh sách: %v", err)
		}
		if len(list.Rows) != 100 || !list.Partial {
			t.Fatalf("danh sách = %d dòng, Partial=%v", len(list.Rows), list.Partial)
		}
	}
}

// Lỗi thật của máy chủ ra đúng loại: chạm trần là *query.LimitError, sai mật khẩu là lỗi tạm thời
// (LLD 04 mục 3.2).
func TestScan_ServerErrors(t *testing.T) {
	t.Parallel()
	db, _ := kho(t, []event{{n: 1}, {n: 2}})

	for _, tc := range []struct {
		name, settings, limit string
	}{
		{"đọc quá nhiều dòng", "max_rows_to_read = 1", query.LimitRows},
		{"hết bộ nhớ", "max_memory_usage = 1", query.LimitMemory},
		{"quá giờ", "max_execution_time = 0.000001", query.LimitTime},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// Tài khoản riêng của bài, trần thấp đến mức câu nào cũng chạm.
			b := make([]byte, 8)
			if _, err := rand.Read(b); err != nil {
				t.Fatal(err)
			}
			user := "test_" + hex.EncodeToString(b)
			testkit.ClickHouseExec(t, "CREATE USER "+user+" IDENTIFIED BY '"+chtest.Password.Reveal()+"' SETTINGS "+tc.settings)
			t.Cleanup(func() { testkit.ClickHouseExec(t, "DROP USER "+user) })
			testkit.ClickHouseExec(t, "GRANT SELECT ON "+db+".* TO "+user)
			cfg := chtest.Config(db, user)
			client, err := chquery.Open(t.Context(), cfg)
			if err != nil {
				t.Fatalf("chquery.Open: %v", err)
			}
			defer func() { _ = client.Close() }()
			events := storage.NewEvents(client)
			// Câu danh sách đi đường quét, câu stats đi đường gom: cùng một loại lỗi.
			_, listErr := run(t, events, "*")
			_, statsErr := stats(t, events, "* | stats count by user.name")
			for _, err := range []error{listErr, statsErr} {
				var le *query.LimitError
				if !errors.As(err, &le) || le.Limit != tc.limit {
					t.Errorf("Run = %v, muốn *LimitError{%s}", err, tc.limit)
				}
			}
		})
	}

	t.Run("sai mật khẩu", func(t *testing.T) {
		t.Parallel()
		cfg := chtest.Config(db, "siem_reader")
		cfg.Password = logging.Secret("wrong")
		inserter, err := chquery.OpenInserter(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = inserter.Close() }()
		_, err = inserter.Inspect(t.Context(), "events")
		var che *chquery.Error
		if !errors.As(err, &che) || che.Kind() != "authentication_failed" || errclass.Of(err) != errclass.Transient {
			t.Errorf("Inspect = %v (nhóm %v)", err, errclass.Of(err))
		}
	})
}

// TestScan_CutMidStream_Nano12_INV06: đường đứt giữa lúc đang đọc một câu trả lời dài thì Run trả lỗi tạm thời và không
// trả bảng nào: số đếm dở sẽ bị đọc thành số thật. Driver báo chỗ đứt như lỗi giải mã khối, nên bài giữ cho chquery
// không xếp nó thành lỗi lập trình.
func TestScan_CutMidStream_Nano12_INV06(t *testing.T) {
	t.Parallel()
	db, _ := kho(t, nil)
	// Đủ nhiều dòng để câu trả lời dài hơn ngưỡng cắt nhiều lần. "007" khớp 7 chỉ bằng Go, nên mọi dòng phải đi qua mạng.
	testkit.ClickHouseExec(t, "INSERT INTO "+db+".events (event_id, time, received_at, expires_at, user_name)"+
		" SELECT reinterpretAsFixedString(toUInt128(number + 1)), fromUnixTimestamp64Milli("+strconv.FormatInt(base.UnixMilli(), 10)+
		"), now64(3), now() + INTERVAL 3 DAY, '007' FROM numbers(200000)")
	proxy := testkit.NewProxy(t, testkit.ClickHouseAddr()[0])
	cfg := chtest.Config(db, "siem_reader")
	cfg.Addr = []string{proxy.Addr()}
	events := reader(t, cfg)
	const src = "user.name=7 | stats count"

	if got, err := run(t, events, src); err != nil || len(got.Rows) != 1 || got.Rows[0][0] != "200000" {
		t.Fatalf("khi đường còn sống: %v, %v", got.Rows, err)
	}
	proxy.CutReplyAfter(64 << 10)
	got, err := run(t, events, src)
	if err == nil || errclass.Of(err) != errclass.Transient {
		t.Errorf("đứt giữa lúc đọc: %v, %v (nhóm %v); muốn lỗi tạm thời", got.Rows, err, errclass.Of(err))
	}
	if len(got.Columns) != 0 {
		t.Errorf("Run trả bảng dở: %v", got)
	}
}

// Kho chết hay không tới được thì Run trả lỗi tạm thời, không trả bảng rỗng (INV-06).
func TestScan_StoreUnreachable_INV06(t *testing.T) {
	t.Parallel()
	db, _ := kho(t, []event{{n: 1}})
	proxy := testkit.NewProxy(t, testkit.ClickHouseAddr()[0])
	cfg := chtest.Config(db, "siem_reader")
	cfg.Addr = []string{proxy.Addr()}
	events := reader(t, cfg)
	proxy.Cut()
	for _, src := range []string{"*", "* | stats count"} {
		got, err := stats(t, events, src)
		if err == nil || errclass.Of(err) != errclass.Transient {
			t.Errorf("Run(%q) = %v, %v; muốn lỗi tạm thời", src, got, err)
		}
		if !slices.Equal(got.Columns, nil) {
			t.Errorf("Run(%q) trả bảng dở: %v", src, got)
		}
	}
}
