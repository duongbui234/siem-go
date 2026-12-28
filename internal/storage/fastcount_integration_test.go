//go:build integration

package storage_test

import (
	"context"
	"errors"
	"hash/fnv"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	gocmp "github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/storage"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// marks là storage.Marks của test: mốc và giờ đặt sẵn.
type marks struct {
	scanned time.Time
	hours   []time.Time
	err     error // khác nil: không đọc được mốc
}

// DuplicateMarks trả đúng những gì test đặt.
func (m marks) DuplicateMarks(context.Context, time.Time, time.Time) (time.Time, []time.Time, error) {
	return m.scanned, m.hours, m.err
}

// countedEvent là một dòng cho bài đếm: event là mã, at và ingest lệch so với base.
type countedEvent struct {
	event      int
	at, ingest time.Duration
	noTime     bool
	signal     bool // dòng tín hiệu: nguồn là "findings"
	user       string
	port       int
}

// insertCounted chèn các dòng bằng tài khoản quản trị, để test đặt được cả ingest_time.
func insertCounted(t *testing.T, db string, rows []countedEvent) {
	t.Helper()
	const layout = "2006-01-02 15:04:05.000"
	values := make([]string, len(rows))
	for i, r := range rows {
		at, ingest := base.Add(r.at), base.Add(r.ingest)
		received := at.Add(time.Second)
		if r.noTime {
			received = at
		}
		source := "web-0" + strconv.Itoa(r.event%2)
		if r.signal {
			source = query.FindingsSource
		}
		values[i] = "(reinterpretAsFixedString(toUInt128(" + strconv.Itoa(r.event) + ")), '" + at.Format(layout) + "', '" +
			received.Format(layout) + "', '" + ingest.Format(layout) + "', now() + INTERVAL 3 DAY, '" +
			source + "', '" + r.user + "', " + strconv.Itoa(r.port) + ")"
	}
	// Câu của test, mọi mảnh do test đặt: không có giá trị người dùng nào để tiêm.
	testkit.ClickHouseExec(t, "INSERT INTO "+db+".events (event_id, time, received_at, ingest_time, expires_at, source_id, user_name, src_port) VALUES "+
		strings.Join(values, ", "))
}

// withoutEvidence giữ của bằng chứng đúng số sự kiện: đường tìm không thu phần còn lại (xem storage.ForSearch). Mọi ô
// và số sự kiện vẫn phải giống.
func withoutEvidence(t query.Table) query.Table {
	t.Evidence = slices.Clone(t.Evidence)
	for i := range t.Evidence {
		t.Evidence[i] = query.Evidence{Events: t.Evidence[i].Events}
	}
	return t
}

// countQueries là các câu gom mà bản trùng làm đổi số, cùng vài câu không đổi, đi qua mọi dạng SQL của kho.
var countQueries = []string{
	"* | stats count, sum(src_endpoint.port), avg(src_endpoint.port), p95(src_endpoint.port), dc(user.name), min(time), max(time), first(user.name), last(user.name) by source_id",
	"* | stats count by user.name",
	"user.name=ali* | stats count",
	"* | top 3 user.name",
	"* | timechart span=1h count by source_id",
	"* | chart sum(src_endpoint.port) over source_id by user.name",
}

// compare chạy mỗi câu trên hai kho và trả những câu cho bảng khác nhau; cả hai phải gom ở kho.
func compare(t *testing.T, events, fast *storage.Events, tr query.TimeRange, src query.Sources) (differ []string) {
	t.Helper()
	for _, text := range countQueries {
		p := compile(t, text)
		want, err := query.Run(t.Context(), query.Store{Scanner: events, Aggregator: events}, p, tr, src, query.DefaultLimits())
		if err != nil {
			t.Fatalf("%q, bỏ trùng cả khoảng: %v", text, err)
		}
		got, err := query.Run(t.Context(), query.Store{Scanner: events, Aggregator: fast}, p, tr, src, query.DefaultLimits())
		if err != nil {
			t.Fatalf("%q, đếm nhanh: %v", text, err)
		}
		if want.Path != query.PathClickHouse || got.Path != query.PathClickHouse {
			t.Fatalf("%q chạy đường %s và %s, muốn kho gom cả hai", text, want.Path, got.Path)
		}
		if diff := gocmp.Diff(withoutEvidence(want), got, gocmp.Comparer(sameValue), cmpopts.EquateEmpty()); diff != "" {
			differ = append(differ, text)
			t.Logf("%q (-bỏ trùng +nhanh):\n%s", text, diff)
		}
	}
	return differ
}

// Đếm nhanh ra đúng con số của đường bỏ trùng cả khoảng, với mọi kiểu bản trùng: trong một giờ, vắt hai giờ, parser đọc
// giờ khác, không ghi giờ (cách nhau một giờ, và cách hơn một ngày), và bản tới sau lúc xét (INV-11).
func TestCount_FastEqualsExact_INV11(t *testing.T) {
	t.Parallel()
	const h = time.Hour
	db := chtest.Database(t)
	users := []string{"alice", "bob", "root", "alina"}
	var rows []countedEvent
	one := func(event int, at time.Duration, noTime bool) countedEvent {
		return countedEvent{event: event, at: at, ingest: at + time.Second, noTime: noTime, user: users[event%len(users)], port: 1000 + event}
	}
	for i := range 90 {
		rows = append(rows, one(i, -time.Duration(3+i%3)*h+time.Duration(i)*time.Second, false))
	}
	rows = append(rows,
		one(100, -5*h, false), one(100, -5*h, false), // trong một giờ
		one(101, -4*h+59*time.Minute, false), one(101, -3*h, false), // vắt hai giờ
		one(102, -5*h, false), one(102, -3*h, false), // parser mới đọc giờ khác
		one(103, -4*h, true), one(103, -3*h, true), // không ghi giờ
		one(104, -30*h, true), one(104, -3*h, true), // không ghi giờ, ngoài cửa sổ của việc nền
		one(105, -2*h, false), // bản kia tới ngay lúc tìm
		one(106, -6*h, false), // bản kia tới sau mốc, đã được vài phút
	)
	insertCounted(t, db, rows)

	events := reader(t, chtest.Config(db, "siem_reader"))
	// Danh sách giờ lấy lúc chưa có hai bản gửi lại bên dưới, nên nó đúng là thứ một lượt xét mười phút trước để lại.
	hours, _, err := events.DuplicateHours(t.Context(), time.Unix(0, 0))
	if err != nil {
		t.Fatalf("DuplicateHours: %v", err)
	}
	// Hai bản không ghi giờ của sự kiện 104 cách nhau 27 giờ. Ở đây một lượt xét thấy cả hai vì dữ liệu nhỏ; ngoài thật
	// chúng rơi vào hai lượt khác nhau và không giờ nào bị đánh dấu. Bỏ giờ cũ khỏi danh sách để dựng đúng cảnh đó.
	hours = slices.DeleteFunc(hours, func(at time.Time) bool { return at.Equal(base.Add(-30 * h)) })
	now := time.Now()
	scanned := now.Add(-10 * time.Minute)
	justNow, minutesAgo := one(105, -2*h, false), one(106, -6*h, false)
	justNow.ingest, minutesAgo.ingest = now.Sub(base), now.Add(-5*time.Minute).Sub(base)
	insertCounted(t, db, []countedEvent{justNow, minutesAgo})

	tr := query.TimeRange{From: base.Add(-31 * h), To: base.Add(h)}
	// Người chỉ được đọc một nguồn: cả phần đếm thẳng lẫn phần bỏ trùng phải bỏ nguồn kia. Đường tìm không thu tập nguồn
	// nên query.Run không kiểm lại được; đây là chỗ giữ điều đó.
	for name, src := range map[string]query.Sources{
		"chỉ một nguồn": query.OnlySources([]string{"web-01"}),
		"trừ một nguồn": query.AllSources("web-01"),
	} {
		t.Run(name, func(t *testing.T) {
			if differ := compare(t, events, events.ForSearch(marks{scanned: scanned, hours: hours}), tr, src); len(differ) > 0 {
				t.Errorf("câu ra khác: %q", differ)
			}
			got, err := query.Run(t.Context(), query.Store{Scanner: events, Aggregator: events.ForSearch(marks{scanned: scanned, hours: hours})},
				compile(t, "* | stats count by source_id"), tr, src, query.DefaultLimits())
			if err != nil || len(got.Rows) != 1 {
				t.Fatalf("gom theo nguồn: %v, %v; muốn đúng một nguồn", got.Rows, err)
			}
			if !src.Allows(got.Rows[0][0], nil) {
				t.Errorf("câu gom tính cả nguồn %q ngoài phạm vi", got.Rows[0][0])
			}
		})
	}
	for name, tc := range map[string]struct {
		marks   marks
		differs bool
	}{
		// Lượt xét của câu tìm phải thấy bản tới vài phút trước: chỉ nó thấy được.
		"mốc thật": {marks: marks{scanned: scanned, hours: hours}},
		// Mốc đặt ở tương lai làm lượt xét của câu tìm không thấy dòng nào, như thể bản gửi lại lọt vào ngay sau nó. Vế
		// "giờ này vừa nhận dòng" trong câu gom phải đỡ được. Giờ của bản cũ hơn một phút thì việc nền đã đánh dấu.
		"bản lọt sau lúc xét": {marks: marks{scanned: now.Add(h), hours: append(slices.Clone(hours), base.Add(-6*h))}},
		// Mốc nói dối là không giờ nào trùng: đường nhanh tin nó và đếm thừa. Đây là bằng chứng đường nhanh được đi.
		"mốc nói dối": {marks: marks{scanned: scanned}, differs: true},
		// Mốc cũ hơn một giờ thì không tin, kể cả khi nó nói dối.
		"mốc đã cũ":        {marks: marks{scanned: now.Add(-2 * h)}},
		"chưa xét lần nào": {},
		// PostgreSQL không trả được mốc: câu vẫn phải ra số đúng, bằng đường bỏ trùng cả khoảng.
		"mốc không đọc được": {marks: marks{scanned: scanned, err: errors.New("the alert store is down")}},
	} {
		t.Run(name, func(t *testing.T) {
			differ := compare(t, events, events.ForSearch(tc.marks), tr, query.AllSources())
			if (len(differ) > 0) != tc.differs {
				t.Errorf("câu ra khác: %q; muốn khác = %v", differ, tc.differs)
			}
		})
	}
}

// Cùng phép so trên dữ liệu ngẫu nhiên trải 150 giờ: câu gom sinh ngẫu nhiên ra đúng bảng của bộ tính Go (INV-08,
// INV-11).
func TestTwoPaths_FastCount_INV11(t *testing.T) {
	t.Parallel()
	seed := envUint(t, "SIEM_TWOPATHS_SEED", rand.Uint64()) //nolint:gosec // G404: dữ liệu test, cần chạy lại được
	t.Logf("chạy lại đúng lượt này: SIEM_TWOPATHS_SEED=%d", seed)
	rows := genFilterEvents(rand.New(rand.NewPCG(seed, 0)), 300) //nolint:gosec // G404: như trên
	// Mỗi sự kiện dời lùi vài giờ theo mã của nó, nên các bản của một sự kiện đi cùng nhau, và phần lớn giờ không có bản
	// trùng nào.
	ids := make([]string, len(rows))
	for i := range rows {
		ids[i] = rows[i].Values[query.FieldEventID]
		f := fnv.New32a()
		_, _ = f.Write([]byte(ids[i]))
		rows[i].Time = rows[i].Time.Add(-time.Duration(2+f.Sum32()%150) * time.Hour)
	}
	db := chtest.Database(t)
	// Ba phần tư sự kiện có giờ riêng (received_at khác time), phần còn lại là log không ghi giờ: loại sau luôn đi đường
	// bỏ trùng.
	insertReceived(t, db, rows, func(i int) time.Duration {
		f := fnv.New32()
		_, _ = f.Write([]byte(ids[i]))
		if f.Sum32()%4 == 0 {
			return 0
		}
		return time.Second
	})
	// Cho mọi dòng thành "đã nhận từ lâu": giờ có dòng mới nhận thì đi đường bỏ trùng và bài không kiểm gì. Mốc viết thẳng
	// bằng chữ, vì bảng sao chép không cho sửa bằng hàm đổi theo lúc chạy như now.
	old := time.Now().UTC().Add(-2 * time.Hour).Format("2006-01-02 15:04:05")
	testkit.ClickHouseExec(t, "ALTER TABLE "+db+".events UPDATE ingest_time = '"+old+"' WHERE 1 SETTINGS mutations_sync = 1")
	events := reader(t, chtest.Config(db, "siem_reader"))
	hours, scanned, err := events.DuplicateHours(t.Context(), time.Unix(0, 0))
	if err != nil {
		t.Fatalf("DuplicateHours: %v", err)
	}
	if len(hours) == 0 || len(hours) > 90 {
		t.Fatalf("%d giờ có trùng trong 150 giờ: dữ liệu không còn chia hai đường", len(hours))
	}
	fast := events.ForSearch(marks{scanned: scanned, hours: hours})

	// Đường nhanh được đi thật: bảo nó không giờ nào trùng thì nó đếm thừa.
	all := query.TimeRange{From: base.Add(-160 * time.Hour), To: base.Add(2 * time.Hour)}
	count := compile(t, "* | stats count")
	lied, err := query.Run(t.Context(), query.Store{Scanner: events, Aggregator: events.ForSearch(marks{scanned: scanned})}, count, all, query.AllSources(), query.DefaultLimits())
	if err != nil {
		t.Fatalf("mốc nói dối: %v", err)
	}
	truth, err := query.Run(t.Context(), query.Store{Scanner: memory(rows)}, count, all, query.AllSources(), query.DefaultLimits())
	if err != nil {
		t.Fatalf("bộ tính Go: %v", err)
	}
	if lied.Rows[0][0] == truth.Rows[0][0] {
		t.Fatalf("mốc nói dối vẫn ra %s: không dòng nào đi đường nhanh", truth.Rows[0][0])
	}

	compared := 0
	for i := range uint64(2000) {
		g := generator{Rand: rand.New(rand.NewPCG(seed, i+1)), ids: ids} //nolint:gosec // G404: như trên
		src, _ := g.allQuery()
		plan, err := query.Compile(src)
		if err != nil || plan.Stats == nil {
			continue
		}
		plan = plan.At(base.Add(2*time.Hour), time.UTC)
		from := base.Add(-time.Duration(g.IntN(150)) * time.Hour)
		tr := query.TimeRange{From: from, To: from.Add(time.Duration(1+g.IntN(150)) * time.Hour)}
		got, err := query.Run(t.Context(), query.Store{Scanner: events, Aggregator: fast}, plan, tr, query.AllSources(), query.DefaultLimits())
		if err != nil || got.Path != query.PathClickHouse {
			continue // trần, hay câu Go gom: TestTwoPaths_AllCommands_INV08 lo
		}
		want, err := query.Run(t.Context(), query.Store{Scanner: memory(rows)}, plan, tr, query.AllSources(), query.DefaultLimits())
		if err != nil {
			continue // đường Go bỏ vì trần nhóm mà kho trả lời được
		}
		want.Path = got.Path
		if diff := gocmp.Diff(withoutEvidence(want), got, gocmp.Comparer(sameValue), cmpopts.EquateEmpty()); diff != "" {
			t.Fatalf("câu %d (SIEM_TWOPATHS_SEED=%d): %q\nkhoảng %s .. %s\n%s", i, seed, src,
				tr.From.Format(time.RFC3339), tr.To.Format(time.RFC3339), diff)
		}
		compared++
	}
	t.Logf("%d giờ có trùng, %d câu gom đã so", len(hours), compared)
	if compared < 300 {
		t.Errorf("chỉ so được %d câu: bộ sinh không còn tới kho", compared)
	}
}

// Hai bản cùng event_id và cùng giờ mà khác nội dung (gửi lại đúng lúc nâng parser): câu danh sách và câu gom ở Go phải
// chọn bản kho nhận sau, như trang một sự kiện, dù bản đó được chèn trước hay sau. Không có khoá phụ thì ClickHouse
// chọn bản bất kỳ, và hai lần tìm liền nhau có thể trả hai tên người khác nhau (INV-11). Câu gom đẩy xuống kho chưa
// được bảo đảm (TD-55), nên không có ở đây.
func TestSearch_SameTimeCopies_INV08_INV11(t *testing.T) {
	t.Parallel()
	db, events := kho(t, nil)
	// Mỗi bản một lô, để mỗi bản nằm trong một mảnh riêng và thứ tự chèn khác thứ tự nhận.
	for _, r := range []countedEvent{
		{event: 1, ingest: 2 * time.Minute, user: "new"},
		{event: 1, ingest: time.Minute, user: "old"},
		{event: 2, ingest: time.Minute, user: "old"},
		{event: 2, ingest: 2 * time.Minute, user: "new"},
		{event: 3, ingest: 2 * time.Minute, user: "new"},
		{event: 3, ingest: time.Minute, user: "old"},
		{event: 4, ingest: time.Minute, user: "old"},
		{event: 4, ingest: 2 * time.Minute, user: "new"},
	} {
		insertCounted(t, db, []countedEvent{r})
	}
	tr := query.TimeRange{From: base.Add(-time.Hour), To: base.Add(time.Hour)}
	for _, tc := range []struct{ text, column, want string }{
		{"* | table user.name", "user.name", "new new new new"},
		{"* | sort event_id | table user.name", "user.name", "new new new new"},
		{"* | eval u=user.name | stats count by u", "u", "new"}, // eval giữ việc gom ở Go
	} {
		t.Run(tc.text, func(t *testing.T) {
			t.Parallel()
			got, err := query.Run(t.Context(), query.Store{Scanner: events, Aggregator: events}, compile(t, tc.text), tr, query.AllSources(), query.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			at := slices.Index(got.Columns, tc.column)
			var seen []string
			for _, row := range got.Rows {
				seen = append(seen, row[at])
			}
			if joined := strings.Join(seen, " "); joined != tc.want {
				t.Errorf("%q ra %q, muốn %q", tc.text, joined, tc.want)
			}
		})
	}
}
