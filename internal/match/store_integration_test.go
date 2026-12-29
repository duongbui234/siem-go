//go:build integration

package match_test

import (
	"encoding/binary"
	"encoding/hex"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/match"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/sink/row"
	"github.com/duongbui234/siem-go/internal/storage"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// Seam: EventRow cộng bộ tính của query, so với kho thật đọc qua query.Run. Kho được ghi đúng đường event-sink ghi.

// pick trả một phần tử ngẫu nhiên của xs.
func pick[T any](r *rand.Rand, xs ...T) T { return xs[r.IntN(len(xs))] }

// address16 trả 16 byte của địa chỉ s như normalizer ghi vào cột; "" là không có.
func address16(s string) []byte {
	if s == "" {
		return nil
	}
	b := netip.MustParseAddr(s).As16()
	return b[:]
}

// genEvent sinh sự kiện số n với giá trị lấy từ những chỗ hai đường dễ lệch nhau: chữ hoa chữ thường, chữ ngoài
// ASCII, số viết có số 0 đầu, địa chỉ IPv4 bọc IPv6, "::", cổng 0, giờ có phần lẻ dưới mili giây.
func genEvent(r *rand.Rand, n int, base time.Time) *eventv1.NormalizedEvent {
	id := make([]byte, 16)
	binary.BigEndian.PutUint64(id[8:], uint64(n)) //nolint:gosec // G115: số thứ tự nhỏ
	at := base.Add(time.Duration(r.Int64N(int64(30 * time.Minute))))
	ips := []string{"", "::", "45.9.1.2", "::ffff:45.9.1.2", "10.0.0.7", "2001:db8::1", "192.168.1.1"}
	return &eventv1.NormalizedEvent{
		SchemaVersion: 1, EventId: id, SourceId: pick(r, "web-01", "bastion", "Bastion"),
		Time: timestamppb.New(at), ReceivedAt: timestamppb.New(at), ExpiresAt: timestamppb.New(at.AddDate(0, 0, 30)),
		ClassUid: pick[uint32](r, 1007, 3002, 4001, 0), CategoryUid: pick[uint32](r, 0, 1, 3), ActivityId: pick[uint32](r, 0, 1, 2),
		TypeUid: pick[uint64](r, 0, 300201), SeverityId: pick[uint32](r, 0, 2, 4), StatusId: pick[uint32](r, 0, 1, 2),
		Parser: pick(r, "", "sshd", "SSHD"), ParseError: pick(r, "", "no time"),
		TimeSuspect: r.IntN(4) == 0, Truncated: r.IntN(4) == 0, OriginalSize: pick[uint32](r, 0, 5, 9000),
		RawData: []byte(pick(r, "", "Failed password for root", "accepted PASSWORD", "Đặng đăng nhập", "a\x00b \xff failed",
			"powershell -enc SQBFAFgA")),
		UnmappedJson: pick(r, "", `{"pid":"42"}`, `{"pid":7,"tags":["a","B"]}`, `{}`),
		OcsfJson:     []byte("{}"), InstallId: testkit.InstallID[:], SourceAuth: ingestv1.SourceAuth_SOURCE_AUTH_TOKEN,
		Columns: &eventv1.Columns{
			UserName: pick(r, "", "root", "Root", "ROOT", "007", "7", "admin", "đặng", "Đặng"),
			SrcIp:    address16(pick(r, ips...)), SrcPort: pick[uint32](r, 0, 22, 80, 51234),
			DstIp: address16(pick(r, ips...)), DstPort: pick[uint32](r, 0, 22, 443),
			DeviceHostname: pick(r, "", "web-01", "WEB-01", "db-01"),
			ProcessName:    pick(r, "", "sshd", "CMD.EXE", "powershell.exe", "bash"),
			ProcessCmdLine: pick(r, "", "/usr/sbin/sshd -D", "PowerShell -Enc SQBFAFgA", `C:\Windows\cmd.exe /c whoami`),
			DnsQuery:       pick(r, "", "evil.example.com", "EVIL.example.com", "good.test"),
			SrcCountry:     pick(r, "", "VN", "US"), SrcCity: pick(r, "", "Hanoi", "Đà Nẵng", "Berlin"),
			SrcAsn:     pick[uint32](r, 0, 7552, 15169),
			SrcAsOrg:   pick(r, "", "Viettel Group", "GOOGLE LLC"),
			DstCountry: pick(r, "", "US", "DE"), DstCity: pick(r, "", "Mountain View", "Frankfurt am Main"),
			DstAsn:     pick[uint32](r, 0, 3320, 15169),
			DstAsOrg:   pick(r, "", "Deutsche Telekom AG", "Google LLC"),
			HttpUrl:    pick(r, "", "/", "/admin", "/ADMIN/x", "/?q=%27+OR+1=1", "/đặng"),
			HttpStatus: pick[uint32](r, 0, 200, 404, 500),
		},
	}
}

// Mỗi luật khớp lúc sự kiện tới đúng những sự kiện mà tìm lại trong kho cũng thấy (INV-08).
func TestMatch_SameAsStore_INV08(t *testing.T) {
	t.Parallel()
	const count = 600
	base := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)
	r := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // G404: dữ liệu thử, cần lặp lại được
	values := make([][]byte, count)
	rows := make([]row.Row, count)
	ids := make([]string, count)
	for i := range count {
		ev := genEvent(r, i, base)
		v, err := proto.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		values[i], ids[i] = v, hex.EncodeToString(ev.GetEventId())
		rows[i], err = row.Decode(v, row.Position{Offset: int64(i)}, testkit.InstallGate())
		if err != nil {
			t.Fatalf("sự kiện %d: sink không nhận: %v", i, err)
		}
	}

	db := chtest.Database(t)
	ins, err := chquery.OpenInserter(chtest.Config(db, "siem_writer"))
	if err != nil {
		t.Fatalf("OpenInserter: %v", err)
	}
	defer func() { _ = ins.Close() }()
	if err := ins.Insert(t.Context(), row.Table, "seed", row.Columns(rows)); err != nil {
		t.Fatalf("Insert: %v", err)
	}
	client, err := chquery.Open(t.Context(), chtest.Config(db, "siem_reader"))
	if err != nil {
		t.Fatalf("chquery.Open: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	store := query.Store{Scanner: storage.NewEvents(client)}

	queries := []string{
		"class_uid=3002", "class_uid IN (1007, 4001)", "class_uid=0", "category_uid=3 activity_id=1", "type_uid=300201",
		"severity_id>3", "status_id=2", "truncated=1", "time_suspect=1", "original_size=\"\"", "original_size>10",
		"user.name=ROOT", "user.name!=root", `user.name=""`, "user.name=7", "user.name=Đặng", "user.name=ad*",
		"src_endpoint.ip=45.9.1.2", "src_endpoint.ip=::ffff:45.9.1.2", `src_endpoint.ip=""`, "dst_endpoint.ip=2001:db8::1",
		"src_endpoint.port<1024", `src_endpoint.port=""`, "dst_endpoint.port!=22",
		"device.hostname=web-01", "process.name=*.exe", "process.name=power*", "process.cmd_line=*-enc*",
		`process.cmd_line CONTAINS "WHOAMI"`, `process.cmd_line =~ "(?i)power.*sqbf"`, "source_id=bastion", "parser=sshd",
		`parse_error!=""`, "failed", `"failed password"`, "password OR đăng", "ioc=45.9.1.2", "ioc=evil.example.com",
		"src_endpoint.location.country=vn", `src_endpoint.location.city="Đà Nẵng"`,
		"src_endpoint.autonomous_system.number=15169", `src_endpoint.autonomous_system.number=""`,
		"src_endpoint.autonomous_system.name=*google*", "dst_endpoint.location.country!=US",
		"dst_endpoint.location.city=Frank*", "dst_endpoint.autonomous_system.number>10000",
		"dst_endpoint.autonomous_system.name=*telekom*", "http_request.url.url_string=*admin*",
		"http_response.code>=500", `http_response.code=""`,
		"unmapped.pid=42", "unmapped.tags=b", `unmapped.pid=""`, "event_id=" + ids[11],
		"NOT user.name=root AND (src_endpoint.port=22 OR failed)",
		"* | where len(user.name) > 3",
		`* | eval h = lower(device.hostname) | where h="web-01"`,
		`* | where cidr_match("10.0.0.0/8", src_endpoint.ip)`,
		"* | where is_private_ip(dst_endpoint.ip)",
		`* | where date_diff("second", time, time) = 0 AND class_uid = 3002`,
		`user.name=root | eval who = concat(user.name, "@", device.hostname) | where who="root@web-01"`,
	}
	some := 0 // số câu khớp một phần tập: câu khớp tất cả hay không gì thì không phân biệt được hai đường
	for _, src := range queries {
		p, err := query.Compile(src)
		if err != nil {
			t.Errorf("%q: %v", src, err)
			continue
		}
		if !p.PerRow() {
			t.Errorf("%q không chạy được trên từng sự kiện", src)
			continue
		}

		window := query.TimeRange{From: base, To: base.Add(time.Hour)}
		limits := query.DefaultLimits()
		limits.ListRows = count // mặc định 100 dòng; bài cần trọn tập khớp
		table, err := query.Run(t.Context(), store, p, window, query.AllSources(), limits)
		if err != nil {
			t.Errorf("%q trên kho: %v", src, err)
			continue
		}
		column := slices.Index(table.Columns, "event_id")
		if column < 0 || table.Partial {
			t.Fatalf("%q: cột %v, chưa đủ %v", src, table.Columns, table.Partial)
		}
		var stored []string
		for _, r := range table.Rows {
			stored = append(stored, r[column])
		}
		slices.Sort(stored)

		set := match.NewSet([]match.Rule{{ID: "r", Version: 1, Plan: p}})
		var live []string
		var event query.Row
		for i, v := range values {
			decoded, err := decode(&kafkax.Record{Value: v, Offset: int64(i)})
			if err != nil {
				t.Fatal(err)
			}
			match.EventRow(&event, decoded)
			if len(set.Match(decoded.GetClassUid(), &event, nil)) > 0 {
				live = append(live, ids[i])
			}
		}
		slices.Sort(live)

		if diff := cmp.Diff(stored, live); diff != "" {
			t.Errorf("%q (-kho +matcher):\n%s", src, diff)
		}
		if len(live) > 0 && len(live) < count {
			some++
		}
	}
	if some < len(queries)*9/10 {
		t.Errorf("chỉ %d trên %d câu khớp một phần tập: dữ liệu sinh ra không đủ phân biệt", some, len(queries))
	}
}
