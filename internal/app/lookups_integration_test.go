//go:build integration

package app

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/lookup"
	"github.com/duongbui234/siem-go/internal/match"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/sink/row"
	"github.com/duongbui234/siem-go/internal/storage"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// Bảng tra ở ba nơi: matcher, đường Go và câu SQL trong ClickHouse phải ra cùng một tập (INV-08, LLD 12 mục 3.10.3 và
// 10). Bài dùng đúng dây nối của sản phẩm: bản được đưa xuống kho bằng lookup.Publisher và storage.Lookups như jobs làm,
// câu được gắn bảng bằng lookupTables như api làm, kho được đọc bằng storage.Events, và matcher khớp bằng match.Set.

// lookupWorld là một bản cài có PostgreSQL và database ClickHouse riêng cho một bài.
type lookupWorld struct {
	conn      *pgx.Conn // PostgreSQL bằng tài khoản quản trị, để nạp bảng, chuyển bản và sửa giờ
	database  string    // database ClickHouse
	store     *lookup.Store
	tables    func(context.Context, []string) (query.Tables, error)
	warehouse lookupWarehouse
	base      time.Time        // giờ của sự kiện mới nhất
	pg        logging.Secret   // DSN quản trị của database PostgreSQL, cho bài cần đăng nhập bằng role dịch vụ
	identity  install.Identity // danh tính bản cài đã ghi vào database
}

// newLookupWorld dựng hai database trống cùng kết nối ghi bản bảng tra; mọi thứ được đóng khi bài xong.
func newLookupWorld(t *testing.T) *lookupWorld {
	t.Helper()
	pg := testkit.MigratedPostgres(t)
	identity := testkit.InstallPostgres(t, pg)
	conn, err := pgx.Connect(t.Context(), pg.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	shipped, err := shippedLookups()
	if err != nil {
		t.Fatal(err)
	}
	tables, err := lookupTables(conn)
	if err != nil {
		t.Fatal(err)
	}
	w := &lookupWorld{
		conn: conn, database: chtest.Database(t), store: lookup.NewStore(conn, shipped), tables: tables,
		base: time.Now().UTC().Truncate(time.Second).Add(-time.Hour), pg: pg, identity: identity,
	}
	w.warehouse = w.openWarehouse(t, chtest.Config(w.database, "siem_lookup_writer"), chtest.Password)
	return w
}

// openWarehouse mở đường ghi bản bảng tra như jobs: tài khoản ghi theo cfg, dictionary đọc nguồn bằng siem_lookup_source
// với mật khẩu password.
func (w *lookupWorld) openWarehouse(t *testing.T, cfg chquery.Config, password logging.Secret) lookupWarehouse {
	t.Helper()
	copies, err := storage.OpenLookups(cfg, storage.LookupSource{User: lookupSourceUser, Password: password})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = copies.Close() })
	return lookupWarehouse{copies}
}

// load nạp một bản của bảng name từ CSV, như siemctl lookup load: bản ở trạng thái "loading".
func (w *lookupWorld) load(t *testing.T, name string, kind lookup.Kind, csv string) {
	t.Helper()
	table, err := lookup.ReadCSV(strings.NewReader(csv), name, kind)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.store.Publish(t.Context(), table); err != nil {
		t.Fatal(err)
	}
}

// step chạy một lượt của việc lookup-publish với kho warehouse, ghi nhận bằng một giao dịch thường thay cho giao dịch của
// quyền chạy.
func (w *lookupWorld) step(t *testing.T, warehouse lookup.Warehouse) error {
	t.Helper()
	shipped, err := shippedLookups()
	if err != nil {
		t.Fatal(err)
	}
	commit := func(ctx context.Context, f func(pgx.Tx) error) error { return pgx.BeginFunc(ctx, w.conn, f) }
	return lookup.NewPublisher(w.conn, shipped, warehouse, slog.New(slog.DiscardHandler)).Step(t.Context(), commit)
}

// publish chạy một lượt với kho thật và đòi nó trọn vẹn.
func (w *lookupWorld) publish(t *testing.T) {
	t.Helper()
	if err := w.step(t, w.warehouse); err != nil {
		t.Fatalf("đưa bảng tra xuống kho: %v", err)
	}
}

// events mở kho sự kiện bằng tài khoản account: siem_search là đường của api, siem_reader là đường của luật.
func (w *lookupWorld) events(t *testing.T, account string) query.Store {
	t.Helper()
	client, err := chquery.Open(t.Context(), chtest.Config(w.database, account))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	e := storage.NewEvents(client)
	return query.Store{Scanner: e, Aggregator: e}
}

// event là sự kiện đăng nhập thứ i, cũ hơn sự kiện trước một mili giây. Ô nào rỗng thì sự kiện không có trường đó.
func (w *lookupWorld) event(i int, ip, user, host, process string) *eventv1.NormalizedEvent {
	var id [16]byte
	binary.BigEndian.PutUint64(id[8:], uint64(i)+1) //nolint:gosec // G115: i không âm
	at := timestamppb.New(w.base.Add(-time.Duration(i) * time.Millisecond))
	var src []byte
	if ip != "" {
		a := netip.MustParseAddr(ip).As16()
		src = a[:]
	}
	return &eventv1.NormalizedEvent{
		SchemaVersion: 1, EventId: id[:], SourceId: "bastion", SourceAuth: ingestv1.SourceAuth_SOURCE_AUTH_TOKEN,
		InstallId: testkit.InstallID[:], Time: at, ReceivedAt: at,
		ExpiresAt: timestamppb.New(w.base.AddDate(0, 0, 30)), ClassUid: 3002, CategoryUid: 3, TypeUid: 300201,
		Columns: &eventv1.Columns{SrcIp: src, UserName: user, DeviceHostname: host, ProcessName: process},
		RawData: []byte("login"), OcsfJson: []byte("{}"),
	}
}

// insert ghi các sự kiện vào ClickHouse qua đúng phép kiểm và cách xếp cột của event-sink.
func (w *lookupWorld) insert(t *testing.T, events []*eventv1.NormalizedEvent) {
	t.Helper()
	rows := make([]row.Row, len(events))
	for i, ev := range events {
		value, err := proto.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		if rows[i], err = row.Decode(value, row.Position{Offset: int64(i)}, testkit.InstallGate()); err != nil {
			t.Fatal(err)
		}
	}
	ins, err := chquery.OpenInserter(chtest.Config(w.database, "siem_writer"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ins.Close() }()
	// Token gộp trùng theo sự kiện đầu của đợt: bài ghi nhiều đợt thì token chung làm ClickHouse bỏ mọi đợt sau đợt đầu.
	if err := ins.Insert(t.Context(), row.Table, fmt.Sprintf("lookups-%x", events[0].GetEventId()), row.Columns(rows)); err != nil {
		t.Fatal(err)
	}
}

// bind biên dịch câu q và gắn nó với bản đang chạy của các bảng mà nó đọc.
func (w *lookupWorld) bind(t *testing.T, q string) *query.Plan {
	t.Helper()
	plan, err := query.Compile(q)
	if err != nil {
		t.Fatalf("Compile(%s): %v", q, err)
	}
	tables, err := w.tables(t.Context(), plan.TableNames())
	if err != nil {
		t.Fatal(err)
	}
	bound, err := plan.Bind(tables)
	if err != nil {
		t.Fatalf("Bind(%s): %v", q, err)
	}
	return bound
}

// run chạy câu đã gắn trên store, trong khoảng chứa mọi sự kiện của bài.
func (w *lookupWorld) run(ctx context.Context, store query.Store, plan *query.Plan) (query.Table, error) {
	over := query.TimeRange{From: w.base.Add(-time.Hour), To: w.base.Add(time.Minute)}
	return query.Run(ctx, store, plan, over, query.AllSources(), query.DefaultLimits())
}

// answer là run cho bài đòi câu phải chạy được.
func (w *lookupWorld) answer(t *testing.T, store query.Store, plan *query.Plan) query.Table {
	t.Helper()
	got, err := w.run(t.Context(), store, plan)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return got
}

// exec chạy một lệnh không trả dòng (DDL, SYSTEM) bằng tài khoản quản trị của ClickHouse trên database của bài.
func (w *lookupWorld) exec(t *testing.T, sql string) {
	t.Helper()
	user, password := testkit.ClickHouseAdmin()
	client, err := chquery.OpenInserter(chquery.Config{
		Addr: testkit.ClickHouseAddr(), Database: w.database, Username: user, Password: password,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	if err := client.Exec(t.Context(), sql); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// admin chạy một câu bằng tài khoản quản trị của ClickHouse trên database của bài và trả cột chuỗi đầu tiên.
func (w *lookupWorld) admin(t *testing.T, sql string) []string {
	t.Helper()
	user, password := testkit.ClickHouseAdmin()
	client, err := chquery.Open(t.Context(), chquery.Config{
		Addr: testkit.ClickHouseAddr(), Database: w.database, Username: user, Password: password,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	rows, err := client.Query(t.Context(), sql, nil)
	if err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// dictionaries trả tên các dictionary đang có trong database của bài, xếp theo tên.
func (w *lookupWorld) dictionaries(t *testing.T) []string {
	t.Helper()
	return w.admin(t, "SELECT name FROM system.dictionaries WHERE database = currentDatabase() ORDER BY name")
}

// rowCounts trả số dòng của từng bản còn dòng trong lookup_rows, dạng "tên=số", xếp theo tên.
func (w *lookupWorld) rowCounts(t *testing.T) []string {
	t.Helper()
	return w.admin(t, "SELECT concat(dictionary, '=', toString(count())) FROM lookup_rows GROUP BY dictionary ORDER BY dictionary")
}

// state trả trạng thái của từng bản bảng name, dạng "số bản:trạng thái", bản đang chạy có dấu "*".
func (w *lookupWorld) state(t *testing.T, name string) []string {
	t.Helper()
	rows, err := w.conn.Query(t.Context(), `SELECT v.version::text || ':' || v.state ||
		CASE WHEN v.version IS NOT DISTINCT FROM l.version THEN '*' ELSE '' END
		FROM siem.lookup_versions AS v JOIN siem.lookups AS l ON l.name = v.name WHERE v.name = $1 ORDER BY v.version`, name)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// pushedSQL trả câu SQL mới nhất có tra dictionary mà tài khoản siem_search đã chạy xong trên database của bài. Không có
// câu nào là bài hỏng: nghĩa là câu đã tính bằng Go và bài không thử được gì.
func (w *lookupWorld) pushedSQL(t *testing.T) string {
	t.Helper()
	w.exec(t, "SYSTEM FLUSH LOGS")
	got := w.admin(t, "SELECT query FROM system.query_log WHERE current_database = currentDatabase() AND user = 'siem_search' "+
		"AND type = 'QueryFinish' AND query LIKE '%dictGet%' ORDER BY event_time_microseconds DESC LIMIT 1")
	if len(got) != 1 {
		t.Fatal("không câu nào của siem_search tra dictionary")
	}
	return got[0]
}

// memoryRows đưa lên mọi dòng đã có, mới trước, không lọc gì: đường Go thuần, không có kho nào làm hộ.
type memoryRows []query.Row

// Scan cài query.Scanner.
func (m memoryRows) Scan(context.Context, query.ScanPlan) iter.Seq2[query.Row, error] {
	return func(yield func(query.Row, error) bool) {
		for _, r := range m {
			if !yield(r, nil) {
				return
			}
		}
	}
}

// sorted trả các dòng của bảng kết quả dưới dạng chữ đã xếp, để so hai đường mà không phụ thuộc thứ tự nhóm.
func sorted(t query.Table) []string {
	out := make([]string, len(t.Rows))
	for i, r := range t.Rows {
		out[i] = strings.Join(r, "|")
	}
	slices.Sort(out)
	return out
}

// TestLookup_ThreePlaces_INV08: với bốn loại khoá và những giá trị dễ lệch (dải lồng nhau, IPv6, dải phủ tất cả, địa
// chỉ thiếu, dấu chấm cuối, hoa thường ngoài ASCII, ký tự phải thoát trong SQL), matcher, đường Go và ClickHouse ra cùng
// một tập sự kiện với cùng giá trị tra được, và ClickHouse thật sự là bên tra.
func TestLookup_ThreePlaces_INV08(t *testing.T) {
	t.Parallel()
	w := newLookupWorld(t)
	cases := []struct {
		table  string
		kind   lookup.Kind
		field  string
		csv    string
		labels []string
	}{
		{
			table: "dai", kind: lookup.KindIP, field: "src_endpoint.ip",
			csv: "ip,nhan\n10.0.0.0/8,rong\n10.1.0.0/16,vua\n10.1.2.3,hep\n2001:db8::/32,sau\n2001:db8:1::/48,sauhep\n" +
				"203.0.113.7,don\n0.0.0.0/0,bon\n2000::/3,rongsau\n::,thieu\n",
			labels: []string{"rong", "vua", "hep", "sau", "sauhep", "don", "bon", "rongsau"},
		},
		{
			table: "may", kind: lookup.KindDomain, field: "device.hostname",
			csv: "may,nhan\nDC-01,chinh\nweb.example.org,web\n", labels: []string{"chinh", "web"},
		},
		{
			table: "tk", kind: lookup.KindText, field: "user.name",
			csv: "ten,nhan\nRoot,goc\no'brien,nhay\n" + `a\b,gach` + "\nđặng,viet\n", labels: []string{"goc", "nhay", "gach", "viet"},
		},
		{
			table: "bam", kind: lookup.KindHash, field: "process.name",
			csv: "bam,nhan\nABCDEF0123,mot\n", labels: []string{"mot"},
		},
	}
	for _, c := range cases {
		w.load(t, c.table, c.kind, c.csv)
	}
	w.publish(t)

	ips := []string{
		"10.9.9.9", "10.1.9.9", "10.1.2.3", "11.0.0.1", "2001:db8::5", "2001:db8:1::5", "2001:db9::1", "203.0.113.7",
		"203.0.113.8", "", "::", "fe80::1", "0.0.0.0",
	}
	users := []string{"root", "ROOT", "o'brien", "O'BRIEN", `a\b`, `A\B`, "đặng", "Đặng", "", "nobody", "' OR 1=1 --"}
	hosts := []string{
		"dc-01", "DC-01", "Dc-01.", "dc-01..", "dc-02", "web.example.org", "WEB.example.ORG.", "sub.web.example.org", "",
		"đc-01",
	}
	processes := []string{"abcdef0123", "ABCDEF0123", "abcdef012", "", "abcdef0123."}
	const n = 143 // đủ để mỗi giá trị đi cùng nhiều giá trị của cột khác
	events := make([]*eventv1.NormalizedEvent, n)
	var held memoryRows
	for i := range events {
		events[i] = w.event(i, ips[i%len(ips)], users[i%len(users)], hosts[i%len(hosts)], processes[i%len(processes)])
		var r query.Row
		match.EventRow(&r, events[i])
		held = append(held, r)
	}
	w.insert(t, events)
	memory := query.Store{Scanner: held}
	search, rules := w.events(t, "siem_search"), w.events(t, "siem_reader")

	for _, c := range cases {
		from := fmt.Sprintf("class_uid=3002 | lookup %s %s as x", c.table, c.field)
		conditions := []string{"NOT x.nhan=*"}
		for _, l := range c.labels {
			conditions = append(conditions, "x.nhan="+l)
		}
		for _, cond := range conditions {
			q := from + " | where " + cond
			// Đường Go là chuẩn: nó chạy trên đủ mọi dòng.
			want := sorted(w.answer(t, memory, w.bind(t, q+" | table event_id, x.nhan")))
			if !strings.HasPrefix(cond, "NOT") && len(want) == 0 {
				t.Errorf("%s: không sự kiện nào khớp, bài không thử được gì", q)
			}
			for account, store := range map[string]query.Store{"siem_search": search, "siem_reader": rules} {
				if got := sorted(w.answer(t, store, w.bind(t, q+" | table event_id, x.nhan"))); !slices.Equal(got, want) {
					t.Errorf("%s bằng %s: ClickHouse %d dòng, Go %d dòng\n%v\n%v", q, account, len(got), len(want), got, want)
				}
			}

			set := match.NewSet([]match.Rule{{ID: "r", Version: 1, Plan: w.bind(t, q)}})
			var matched []string
			for _, ev := range events {
				var r query.Row
				match.EventRow(&r, ev)
				if len(set.Match(3002, &r, nil)) > 0 {
					matched = append(matched, hex.EncodeToString(ev.GetEventId()))
				}
			}
			var ids []string
			for _, line := range want {
				id, _, _ := strings.Cut(line, "|")
				ids = append(ids, id)
			}
			slices.Sort(matched)
			if !slices.Equal(matched, ids) {
				t.Errorf("%s: matcher %d sự kiện, Go %d\n%v\n%v", q, len(matched), len(ids), matched, ids)
			}
		}

		grouped := from + " | stats count by x.nhan"
		want := w.answer(t, memory, w.bind(t, grouped))
		got := w.answer(t, search, w.bind(t, grouped))
		if got.Path != query.PathClickHouse {
			t.Errorf("%s: chạy ở %q, muốn ClickHouse tự gom", grouped, got.Path)
		}
		if !slices.Equal(sorted(got), sorted(want)) {
			t.Errorf("%s: ClickHouse %v, Go %v", grouped, sorted(got), sorted(want))
		}
	}
}

// TestLookup_OneMillion: bảng một triệu địa chỉ vẫn tra được trong kho, câu SQL chỉ mang tên dictionary chứ không mang
// danh sách, nên dưới 8 KiB.
func TestLookup_OneMillion(t *testing.T) {
	t.Parallel()
	w := newLookupWorld(t)
	const rows = 1_000_000
	var csv strings.Builder
	csv.WriteString("ip,nguon\n")
	for i := range rows {
		fmt.Fprintf(&csv, "10.%d.%d.%d,thu\n", i>>16, i>>8&255, i&255)
	}
	w.load(t, "xau", lookup.KindIP, csv.String())
	started := time.Now()
	w.publish(t)
	t.Logf("đưa %d dòng xuống ClickHouse mất %v", rows, time.Since(started).Round(time.Millisecond))

	ips := []string{"10.0.0.0", "10.15.66.63", "10.7.7.7", "10.15.66.64", "192.0.2.1"}
	events := make([]*eventv1.NormalizedEvent, len(ips))
	for i, ip := range ips {
		events[i] = w.event(i, ip, "u", "h", "")
	}
	w.insert(t, events)
	store := w.events(t, "siem_search")

	for q, want := range map[string]int{
		"class_uid=3002 | lookup xau src_endpoint.ip as x | where x.nguon=* | stats count":                        1,
		"class_uid=3002 | lookup xau src_endpoint.ip as x | where x.nguon=* | table src_endpoint.ip, x.nguon":     3,
		"class_uid=3002 | lookup xau src_endpoint.ip as x | where NOT x.nguon=* | table src_endpoint.ip, x.nguon": 2,
	} {
		got := w.answer(t, store, w.bind(t, q))
		if len(got.Rows) != want {
			t.Errorf("%s: %v", q, got.Rows)
		}
		if strings.HasSuffix(q, "stats count") && (got.Path != query.PathClickHouse || got.Rows[0][0] != "3") {
			t.Errorf("%s: %v ở %q, muốn 3 ở ClickHouse", q, got.Rows, got.Path)
		}
		sql := w.pushedSQL(t)
		if len(sql) >= 8<<10 {
			t.Errorf("%s: câu SQL dài %d byte, muốn dưới 8 KiB", q, len(sql))
		}
	}
}

// TestLookup_SwapDuringQuery: câu đang chạy trên bản cũ vẫn trả đúng bản cũ khi bản mới được phát hành giữa chừng; bản
// cũ còn trong kho một giờ; sau đó nó bị xoá và câu còn cầm nó tính bằng Go, không hỏng.
func TestLookup_SwapDuringQuery(t *testing.T) {
	t.Parallel()
	w := newLookupWorld(t)
	w.load(t, "xau", lookup.KindIP, "ip,nguon\n10.0.0.1,cu\n")
	w.publish(t)
	const n = 4000
	events := make([]*eventv1.NormalizedEvent, n)
	for i := range events {
		events[i] = w.event(i, "10.0.0.1", "u", "h", "")
	}
	w.insert(t, events)
	store := w.events(t, "siem_search")
	const q = "class_uid=3002 | lookup xau src_endpoint.ip as x | stats count by x.nguon"
	old := w.bind(t, q)
	check := func(got query.Table, source, path string) {
		t.Helper()
		if want := []string{source + "|" + fmt.Sprint(n)}; !slices.Equal(sorted(got), want) || got.Path != path {
			t.Errorf("kết quả %v ở %q, muốn %v ở %q", sorted(got), got.Path, want, path)
		}
	}

	// Câu trên bản cũ chạy lặp liên tục trong lúc bản mới được phát hành, nên chắc chắn có câu chạy chồng lên các bước
	// phát hành mà bài không phải đoán một câu kéo dài bao lâu (phép hãm của ClickHouse không đủ đều để dựa vào).
	w.load(t, "xau", lookup.KindIP, "ip,nguon\n10.0.0.1,moi\n")
	type outcome struct {
		table query.Table
		err   error
	}
	started, stop, done := make(chan struct{}), make(chan struct{}), make(chan []outcome, 1)
	go func() {
		var all []outcome
		for {
			table, err := w.run(t.Context(), store, old)
			all = append(all, outcome{table, err})
			if len(all) == 1 {
				close(started)
			}
			select {
			case <-stop:
			case <-t.Context().Done(): // bài đã hỏng ở chỗ khác: đừng quay mãi
			default:
				if err == nil {
					continue
				}
			}
			done <- all
			return
		}
	}()
	<-started
	w.publish(t)
	close(stop)
	for _, during := range <-done {
		if during.err != nil {
			t.Fatalf("câu đang chạy lúc đổi bảng hỏng: %v", during.err)
		}
		check(during.table, "cu", query.PathClickHouse)
	}
	if got, want := w.state(t, "xau"), []string{"1:ready", "2:ready*"}; !slices.Equal(got, want) {
		t.Errorf("các bản sau khi đổi = %v, muốn %v", got, want)
	}
	// Nhịp kế tiếp của lookup-publish: bản cũ đã bị thay, nhưng chưa quá một giờ nên không được xoá.
	w.publish(t)
	check(w.answer(t, store, w.bind(t, q)), "moi", query.PathClickHouse)
	check(w.answer(t, store, old), "cu", query.PathClickHouse)
	if got := w.dictionaries(t); len(got) != 2 {
		t.Errorf("dictionary ngay sau khi đổi = %v, muốn còn cả bản cũ", got)
	}

	if _, err := w.conn.Exec(t.Context(), "UPDATE siem.lookup_versions SET superseded_at = superseded_at - interval '2 hours'"); err != nil {
		t.Fatal(err)
	}
	w.publish(t)
	if got := w.dictionaries(t); len(got) != 1 || !strings.HasPrefix(got[0], "lk_xau_v2_") {
		t.Errorf("dictionary sau hơn một giờ = %v, muốn chỉ bản 2", got)
	}
	check(w.answer(t, store, old), "cu", query.PathGo)
}

// deadWrites hỏi kho được nhưng ghi thì vào một địa chỉ không ai nghe: ClickHouse chết đúng lúc đang phát hành.
type deadWrites struct {
	lookupWarehouse
	dead lookupWarehouse
}

// Write thực hiện lookup.Warehouse bằng kết nối chết.
func (d deadWrites) Write(ctx context.Context, name string, t *lookup.Table) error {
	return d.dead.Write(ctx, name, t)
}

// TestLookup_PublishFails_INV06: ClickHouse chết, hay không nạp được dictionary, lúc phát hành thì bản mới ở lại
// "loading" và bản cũ dùng tiếp; lượt sau chạy lại được, không nhân đôi dòng; lỗi không mang mật khẩu.
func TestLookup_PublishFails_INV06(t *testing.T) {
	t.Parallel()
	w := newLookupWorld(t)
	w.load(t, "xau", lookup.KindIP, "ip,nguon\n10.0.0.1,cu\n")
	w.publish(t)
	w.insert(t, []*eventv1.NormalizedEvent{w.event(0, "10.0.0.1", "u", "h", "")})
	store := w.events(t, "siem_search")
	const q = "class_uid=3002 | lookup xau src_endpoint.ip as x | stats count by x.nguon"
	w.load(t, "xau", lookup.KindIP, "ip,nguon\n10.0.0.1,moi\n10.0.0.2,moi\n")

	const wrong = logging.Secret("sai-mat-khau-nguon")
	dead := chtest.Config(w.database, "siem_lookup_writer")
	dead.Addr = []string{"127.0.0.1:1"}
	for name, warehouse := range map[string]lookup.Warehouse{
		"ghi vào kho chết":          deadWrites{lookupWarehouse: w.warehouse, dead: w.openWarehouse(t, dead, chtest.Password)},
		"dictionary không nạp được": w.openWarehouse(t, chtest.Config(w.database, "siem_lookup_writer"), wrong),
	} {
		err := w.step(t, warehouse)
		if err == nil {
			t.Fatalf("%s: lượt phát hành không báo lỗi", name)
		}
		if strings.Contains(err.Error(), wrong.Reveal()) {
			t.Errorf("%s: lỗi mang mật khẩu", name)
		}
		if got, want := w.state(t, "xau"), []string{"1:ready*", "2:loading"}; !slices.Equal(got, want) {
			t.Fatalf("%s: các bản = %v, muốn %v", name, got, want)
		}
		got := w.answer(t, store, w.bind(t, q))
		if !slices.Equal(sorted(got), []string{"cu|1"}) || got.Path != query.PathClickHouse {
			t.Errorf("%s: câu ra %v ở %q, muốn bản cũ ở ClickHouse", name, got.Rows, got.Path)
		}
	}

	w.publish(t)
	if got, want := w.state(t, "xau"), []string{"1:ready", "2:ready*"}; !slices.Equal(got, want) {
		t.Fatalf("các bản = %v, muốn %v", got, want)
	}
	if got := w.answer(t, store, w.bind(t, q)); !slices.Equal(sorted(got), []string{"moi|1"}) {
		t.Errorf("câu sau khi phát hành lại = %v", got.Rows)
	}
	if got := w.admin(t, "SELECT toString(count()) FROM lookup_rows WHERE startsWith(dictionary, 'lk_xau_v2_')"); !slices.Equal(got, []string{"2"}) {
		t.Errorf("số dòng của bản 2 trong lookup_rows = %v, muốn 2", got)
	}
}

// TestLookup_PublishReconciles: lượt nào cũng đưa kho về đúng thứ cần có: bản đang chạy bị mất thì tạo lại, dictionary
// bảng tra không còn bản nào đứng sau thì xoá, dòng của bản đã bỏ biến khỏi lookup_rows còn dòng của bản đang chạy còn đủ
// (ADR-0054, TD-97).
func TestLookup_PublishReconciles(t *testing.T) {
	t.Parallel()
	w := newLookupWorld(t)
	w.load(t, "xau", lookup.KindIP, "ip,nguon\n10.0.0.1,cu\n")
	w.publish(t)
	current := w.dictionaries(t)
	if len(current) != 1 {
		t.Fatalf("dictionary = %v", current)
	}
	w.exec(t, "DROP DICTIONARY "+current[0])
	w.exec(t, "CREATE DICTIONARY lk_rac_v1_000000000000 (k String, v String) PRIMARY KEY k "+
		"SOURCE(NULL()) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)")
	// Dòng không còn dictionary nào đứng sau, như của một bản đã bị xoá dictionary ở bản chạy trước ADR-0054.
	w.exec(t, "INSERT INTO lookup_rows VALUES ('lk_mo_coi_v1_000000000000', 'a', ['a'])")

	w.publish(t)
	if got := w.dictionaries(t); !slices.Equal(got, current) {
		t.Errorf("dictionary sau một lượt = %v, muốn %v", got, current)
	}
	if got, want := w.rowCounts(t), []string{current[0] + "=1"}; !slices.Equal(got, want) {
		t.Errorf("dòng trong lookup_rows = %v, muốn %v", got, want)
	}

	// Bản 2 thay bản 1. Trong một giờ sau đó cả hai còn đủ dictionary và dòng; quá một giờ thì bản 1 mất cả hai.
	w.load(t, "xau", lookup.KindIP, "ip,nguon\n10.0.0.1,moi\n10.0.0.2,moi\n")
	w.publish(t)
	w.publish(t)
	both := w.rowCounts(t)
	if len(both) != 2 {
		t.Fatalf("dòng ngay sau khi đổi bảng = %v, muốn còn cả bản cũ", both)
	}
	if _, err := w.conn.Exec(t.Context(), "UPDATE siem.lookup_versions SET superseded_at = superseded_at - interval '2 hours'"); err != nil {
		t.Fatal(err)
	}
	w.publish(t)
	if got := w.rowCounts(t); len(got) != 1 || !strings.HasPrefix(got[0], "lk_xau_v2_") || !strings.HasSuffix(got[0], "=2") {
		t.Errorf("dòng sau hơn một giờ = %v, muốn đúng 2 dòng của bản 2", got)
	}

	// Khôi phục PostgreSQL về lúc bản 1 còn chạy: bản đã xoá dòng được ghi lại đủ, dù ClickHouse còn nhớ token của lần
	// ghi đầu trong một giờ.
	for _, sql := range []string{
		"UPDATE siem.lookup_versions SET superseded_at = NULL WHERE name = 'xau' AND version = 1",
		"UPDATE siem.lookup_versions SET superseded_at = now() - interval '2 hours' WHERE name = 'xau' AND version = 2",
		"UPDATE siem.lookups SET version = 1 WHERE name = 'xau'",
	} {
		if _, err := w.conn.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	w.publish(t)
	if got, want := w.dictionaries(t), current; !slices.Equal(got, want) {
		t.Errorf("dictionary sau khi khôi phục = %v, muốn %v", got, want)
	}
	if got, want := w.rowCounts(t), []string{current[0] + "=1"}; !slices.Equal(got, want) {
		t.Errorf("dòng sau khi khôi phục = %v, muốn %v", got, want)
	}
}

// TestLookup_PublishKeepsRows_INV06: kho hỏi được mà xoá không được, hay bảng tra trong PostgreSQL đọc không được, thì
// lượt báo lỗi và không dòng nào bị xoá.
func TestLookup_PublishKeepsRows_INV06(t *testing.T) {
	t.Parallel()
	w := newLookupWorld(t)
	w.load(t, "xau", lookup.KindIP, "ip,nguon\n10.0.0.1,cu\n")
	w.publish(t)
	w.exec(t, "INSERT INTO lookup_rows VALUES ('lk_mo_coi_v1_000000000000', 'a', ['a'])")
	before := w.rowCounts(t)

	if _, err := w.conn.Exec(t.Context(), "ALTER TABLE siem.lookup_versions RENAME TO lookup_versions_gone"); err != nil {
		t.Fatal(err)
	}
	if err := w.step(t, w.warehouse); err == nil {
		t.Error("PostgreSQL đọc hỏng mà lượt không báo lỗi")
	}
	if got := w.rowCounts(t); !slices.Equal(got, before) {
		t.Errorf("dòng sau lượt đọc hỏng = %v, muốn còn nguyên %v", got, before)
	}
}

// lateWriter chạy write ngay trong lúc Publisher hỏi bản nào còn dòng: một bản jobs khác (quyền chạy vừa đổi tay) đang
// phát hành một bản mới đúng lúc này.
type lateWriter struct {
	lookupWarehouse
	write func()
}

// Copies ghi bản mới rồi mới trả danh sách, nên danh sách có cả bản đó.
func (l lateWriter) Copies(ctx context.Context) ([]string, error) {
	l.write()
	return l.lookupWarehouse.Copies(ctx)
}

// stuckDrop không xoá được dictionary nào.
type stuckDrop struct{ lookupWarehouse }

// Drop thực hiện lookup.Warehouse bằng một lỗi.
func (stuckDrop) Drop(context.Context, string) error { return errors.New("không xoá được") }

// TestLookup_PublishRace_INV06: bản mới được ghi giữa lúc lượt dọn đang chạy không bị coi là rác, vì danh sách bản còn
// dòng được đọc trước tập bản cần giữ. Đảo hai câu đó thì dòng của bản mới bị xoá và dictionary của nó ra rỗng ở lần
// ClickHouse khởi động lại.
func TestLookup_PublishRace_INV06(t *testing.T) {
	t.Parallel()
	w := newLookupWorld(t)
	w.load(t, "xau", lookup.KindIP, "ip,nguon\n10.0.0.1,cu\n")
	w.publish(t)
	late := lateWriter{lookupWarehouse: w.warehouse, write: func() {
		w.load(t, "xau", lookup.KindIP, "ip,nguon\n10.0.0.1,moi\n10.0.0.2,moi\n")
		if err := w.step(t, w.warehouse); err != nil {
			t.Error(err)
		}
	}}
	if err := w.step(t, late); err != nil {
		t.Fatal(err)
	}
	got := w.rowCounts(t)
	if len(got) != 2 || !strings.HasSuffix(got[1], "=2") {
		t.Errorf("dòng sau lượt chạy chồng = %v, muốn còn cả bản 1 và 2 dòng của bản 2", got)
	}
}

// TestLookup_PublishStuckDrop_INV06: dictionary cũ chưa xoá được thì dòng mà nó đọc cũng ở lại.
func TestLookup_PublishStuckDrop_INV06(t *testing.T) {
	t.Parallel()
	w := newLookupWorld(t)
	w.load(t, "xau", lookup.KindIP, "ip,nguon\n10.0.0.1,cu\n")
	w.publish(t)
	w.load(t, "xau", lookup.KindIP, "ip,nguon\n10.0.0.1,moi\n")
	w.publish(t)
	if _, err := w.conn.Exec(t.Context(), "UPDATE siem.lookup_versions SET superseded_at = superseded_at - interval '2 hours'"); err != nil {
		t.Fatal(err)
	}
	before := w.rowCounts(t)
	if err := w.step(t, stuckDrop{w.warehouse}); err == nil {
		t.Error("xoá dictionary hỏng mà lượt không báo lỗi")
	}
	if got := w.rowCounts(t); !slices.Equal(got, before) {
		t.Errorf("dòng = %v, muốn còn nguyên %v", got, before)
	}
}

// TestLookup_SourcePassword_T79: mật khẩu nguồn nằm trong DDL của dictionary, nhưng ClickHouse che nó khi tài khoản nào
// đọc lại DDL, cũng che trong nhật ký câu lệnh; và tài khoản nguồn không đăng nhập được từ ngoài máy ClickHouse.
func TestLookup_SourcePassword_T79(t *testing.T) {
	t.Parallel()
	w := newLookupWorld(t)
	w.load(t, "xau", lookup.KindIP, "ip,nguon\n10.0.0.1,cu\n")
	w.publish(t)
	name := w.dictionaries(t)[0]
	secret := chtest.Password.Reveal() // trên lab mọi tài khoản siem_* chung mật khẩu này, nên chỉ DDL mới có thể mang nó ra
	if client, err := chquery.Open(t.Context(), chtest.Config(w.database, lookupSourceUser)); err == nil {
		_ = client.Close()
		t.Errorf("%s đăng nhập được từ ngoài máy ClickHouse, trái HOST LOCAL", lookupSourceUser)
	}
	shown := false // có ít nhất một lần đọc được DDL có chỗ mật khẩu, nếu không bài không thử được việc che
	for _, account := range []string{"siem_search", "siem_reader", "siem_writer", "siem_lookup_writer"} {
		client, err := chquery.Open(t.Context(), chtest.Config(w.database, account))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = client.Close() }()
		for _, sql := range []string{
			"SHOW CREATE DICTIONARY " + name,
			"SELECT concat(source, ' ', t.create_table_query) FROM system.dictionaries AS d LEFT JOIN system.tables AS t " +
				"ON t.database = d.database AND t.name = d.name WHERE d.database = currentDatabase()",
			"SELECT query FROM system.query_log WHERE query LIKE 'CREATE DICTIONARY%'",
		} {
			rows, err := client.Query(t.Context(), sql, nil)
			if err != nil {
				continue // không có quyền đọc là kết quả tốt
			}
			for rows.Next() {
				var out string
				if err := rows.Scan(&out); err != nil {
					t.Fatal(err)
				}
				if strings.Contains(out, secret) {
					t.Errorf("%s đọc được mật khẩu nguồn bằng %q", account, sql)
				}
				shown = shown || strings.Contains(out, "PASSWORD '[HIDDEN]'")
			}
			_ = rows.Close()
		}
	}
	if !shown {
		t.Error("không lần đọc nào thấy DDL có mật khẩu đã che: bài không thử được gì")
	}
	w.exec(t, "SYSTEM FLUSH LOGS")
	logged := w.admin(t, "SELECT query FROM system.query_log WHERE current_database = currentDatabase() "+
		"AND query LIKE 'CREATE DICTIONARY%'")
	if len(logged) == 0 {
		t.Fatal("nhật ký câu lệnh không có câu CREATE DICTIONARY nào: bài không thử được gì")
	}
	for _, q := range logged {
		if strings.Contains(q, secret) {
			t.Error("system.query_log ghi mật khẩu nguồn dạng rõ")
		}
	}
}
