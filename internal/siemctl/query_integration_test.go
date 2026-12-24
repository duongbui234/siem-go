//go:build integration

package siemctl_test

import (
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/siemctl"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// Seam: siemctl.Run(query ...) trên ClickHouse thật của lab, như người trực gõ (LLD 04 mục 3.3).

// loginEvent là một dòng bảng events mà bài của `siemctl query` cần.
type loginEvent struct {
	user, src, raw string
}

// queryEnv dựng database riêng chứa events (xảy ra một phút trước) và trả database cùng môi trường
// của một người chỉ có mật khẩu của tài khoản đọc.
func queryEnv(t *testing.T, events []loginEvent) (string, []string) {
	t.Helper()
	db := chtest.Database(t)
	if len(events) > 0 {
		ins, err := chquery.OpenInserter(chtest.Config(db, "siem_writer"))
		if err != nil {
			t.Fatalf("OpenInserter: %v", err)
		}
		defer func() { _ = ins.Close() }()
		at := time.Now().UTC().Add(-time.Minute).Truncate(time.Millisecond)
		n := len(events)
		ids, users, raws, sources := make([]string, n), make([]string, n), make([]string, n), make([]string, n)
		srcs := make([]string, n)
		times, expires := make([]time.Time, n), make([]time.Time, n)
		classes := make([]uint32, n)
		for i, e := range events {
			b := make([]byte, 16)
			b[14], b[15] = byte((i+1)>>8), byte(i+1) //nolint:gosec // G115: ít hơn 65.536 dòng
			ids[i], users[i], raws[i], sources[i], classes[i] = string(b), e.user, e.raw, "bastion", 3002
			times[i], expires[i] = at.Add(time.Duration(i)*time.Millisecond), at.Add(72*time.Hour)
			if srcs[i] = e.src; srcs[i] == "" {
				srcs[i] = "::"
			}
		}
		err = ins.Insert(t.Context(), "events", "query-test", []chquery.Column{
			{Name: "event_id", Values: ids},
			{Name: "time", Values: times},
			{Name: "received_at", Values: times},
			{Name: "expires_at", Values: expires},
			{Name: "source_id", Values: sources},
			{Name: "user_name", Values: users},
			{Name: "raw_data", Values: raws},
			{Name: "src_ip", Values: srcs},
			{Name: "class_uid", Values: classes},
		})
		if err != nil {
			t.Fatalf("Insert: %v", err)
		}
	}
	return db, readerEnv(db, testkit.ClickHouseAddr()[0])
}

// readerEnv là môi trường của `siemctl query` trỏ vào database db qua địa chỉ addr.
func readerEnv(db, addr string) []string {
	return []string{
		"SIEM_CLICKHOUSE_ADDR=" + addr,
		"SIEM_CLICKHOUSE_DATABASE=" + db,
		"SIEM_PASSWORD_SIEM_READER=" + chtest.Password.Reveal(),
	}
}

// Bảng ra stdout ngăn bằng tab với dòng đầu là tên cột; đường tính ra stderr, để stdout dùng được
// trong script.
func TestSiemctlQuery_Table(t *testing.T) {
	t.Parallel()
	_, env := queryEnv(t, []loginEvent{
		{user: "root", src: "45.9.1.2", raw: "Failed password for root"},
		{user: "root", src: "45.9.1.2"},
		{user: "admin", src: "10.0.0.7"},
	})

	stdout, stderr, err := ctl(t, env, "query", "-from", "-15m", "class_uid=3002 | stats count() as lan by src_endpoint.ip")
	if err != nil {
		t.Fatalf("query: %v\n%s", err, stderr)
	}
	if diff := cmp.Diff("src_endpoint.ip\tlan\n45.9.1.2\t2\n10.0.0.7\t1\n", stdout); diff != "" {
		t.Errorf("stdout (-muốn +được):\n%s", diff)
	}
	if stderr != "đường tính: clickhouse\n" {
		t.Errorf("stderr = %q", stderr)
	}

	// Danh sách: mới nhất trước. Cột time đổi theo lần chạy nên chỉ so các cột sau.
	stdout, stderr, err = ctl(t, env, "query", "-from", "-15m", "-to", time.Now().UTC().Format(time.RFC3339), "user.name=ROOT")
	if err != nil {
		t.Fatalf("query: %v\n%s", err, stderr)
	}
	var rows []string
	for i, line := range strings.Split(strings.TrimSuffix(stdout, "\n"), "\n") {
		cells := strings.Split(line, "\t")
		if i > 0 {
			cells[0] = "giờ"
		}
		rows = append(rows, strings.Join(cells, "|"))
	}
	want := []string{
		"time|event_id|source_id|class_uid|user.name|src_endpoint.ip|raw_data",
		"giờ|00000000000000000000000000000002|bastion|3002|root|45.9.1.2|",
		"giờ|00000000000000000000000000000001|bastion|3002|root|45.9.1.2|Failed password for root",
	}
	if diff := cmp.Diff(want, rows); diff != "" {
		t.Errorf("stdout (-muốn +được):\n%s", diff)
	}
	if stderr != "đường tính: go\n" {
		t.Errorf("stderr = %q", stderr)
	}
}

// Log do người lạ viết không điều khiển được terminal: ESC, CR, U+009B, byte hỏng, tab và xuống dòng
// đều ra dạng chữ, và không tự tạo thêm cột hay dòng (T-42).
func TestSiemctlQuery_ControlChars_T42(t *testing.T) {
	t.Parallel()
	evil := "a\x1b[2J\x07b\rc\u009bd\xffe\tf\ng\\x1b\u202eĐặng"
	_, env := queryEnv(t, []loginEvent{{user: evil, raw: evil}})
	const shown = `a\x1b[2J\ab\rc\u009bd\xffe\tf\ng\\x1b\u202eĐặng`

	for _, src := range []string{"*", "* | stats count by user.name, raw_data"} {
		stdout, stderr, err := ctl(t, env, "query", "-from", "-15m", src)
		if err != nil {
			t.Fatalf("query %q: %v\n%s", src, err, stderr)
		}
		lines := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
		if len(lines) != 2 {
			t.Fatalf("%q: %d dòng, muốn 2: %q", src, len(lines), stdout)
		}
		if strings.Count(lines[1], shown) != 2 {
			t.Errorf("%q: muốn giá trị đã thoát %s ở hai cột, được %s", src, shown, lines[1])
		}
		for _, r := range strings.ReplaceAll(strings.ReplaceAll(stdout, "\t", ""), "\n", "") {
			if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == 0x202e || r == utf8.RuneError {
				t.Errorf("%q: stdout còn ký tự %U", src, r)
			}
		}
	}
}

// Một lần in tối đa 100 dòng và nói còn bao nhiêu; where sau stats vẫn thấy mọi nhóm, không chỉ 100
// nhóm được in.
func TestSiemctlQuery_Prints100(t *testing.T) {
	t.Parallel()
	events := make([]loginEvent, 0, 160)
	for i := range 150 {
		events = append(events, loginEvent{user: "u" + strconv.Itoa(1000+i)})
	}
	events = append(events, loginEvent{user: "u1149"}) // nhóm lớn nhất, đứng cuối theo tên
	_, env := queryEnv(t, events)

	stdout, stderr, err := ctl(t, env, "query", "-from", "-15m", "* | stats count by user.name")
	if err != nil {
		t.Fatalf("query: %v\n%s", err, stderr)
	}
	if got := strings.Count(stdout, "\n"); got != 101 || !strings.HasPrefix(stdout, "user.name\tcount\nu1149\t2\n") {
		t.Errorf("%d dòng, đầu là %.40q", got, stdout)
	}
	if want := "chưa đủ: chỉ in 100 trong 150 nhóm"; !strings.Contains(stderr, want) {
		t.Errorf("stderr = %q, muốn chứa %q", stderr, want)
	}

	stdout, _, err = ctl(t, env, "query", "-from", "-15m", "* | stats count by user.name | where count=1 user.name!=u1000")
	if err != nil || strings.Count(stdout, "\n") != 101 {
		t.Errorf("where: %v, %d dòng", err, strings.Count(stdout, "\n"))
	}

	stdout, stderr, err = ctl(t, env, "query", "-from", "-15m", "*")
	if err != nil || strings.Count(stdout, "\n") != 101 || !strings.Contains(stderr, "chưa đủ: còn sự kiện khớp") {
		t.Errorf("danh sách: %v, %d dòng, stderr %q", err, strings.Count(stdout, "\n"), stderr)
	}
}

// Kho chết thì lệnh thoát 1 và không in bảng nào, kể cả khi đứt giữa lúc đang đọc kết quả: một bảng
// rỗng hay thiếu sẽ bị đọc thành "không có gì xảy ra" (INV-06).
func TestQuery_StoreDown_Nano12_INV06(t *testing.T) {
	t.Parallel()
	db, _ := queryEnv(t, nil)
	// Đủ nhiều dòng để câu trả lời dài hơn ngưỡng cắt nhiều lần. "007" khớp 7 chỉ bằng Go, nên mọi
	// dòng phải đi qua mạng.
	testkit.ClickHouseExec(t, "INSERT INTO "+db+".events (event_id, time, received_at, expires_at, user_name)"+
		" SELECT reinterpretAsFixedString(toUInt128(number + 1)), now64(3) - INTERVAL 1 MINUTE, now64(3), now() + INTERVAL 3 DAY, '007'"+
		" FROM numbers(200000)")
	proxy := testkit.NewProxy(t, testkit.ClickHouseAddr()[0])
	env := readerEnv(db, proxy.Addr())
	const src = "user.name=7 | stats count"

	stdout, stderr, err := ctl(t, env, "query", "-from", "-15m", src)
	if err != nil || stdout != "count\n200000\n" {
		t.Fatalf("khi kho còn sống: %v, %q\n%s", err, stdout, stderr)
	}

	for name, breakIt := range map[string]func(){
		"đứt giữa lúc đọc": func() { proxy.CutReplyAfter(64 << 10) },
		"kho chết":         proxy.Cut,
	} {
		proxy.Restore()
		breakIt()
		stdout, _, err := ctl(t, env, "query", "-from", "-15m", src)
		if err == nil || siemctl.ExitCode(err) != 1 || stdout != "" {
			t.Errorf("%s: mã %d, lỗi %v, stdout %q; muốn mã 1 và không in gì", name, siemctl.ExitCode(err), err, stdout)
		}
		// Người gọi trong tiến trình (jobs) dựa vào nhóm lỗi để thử lại thay vì dừng.
		if errclass.Of(err) != errclass.Transient {
			t.Errorf("%s: nhóm %v, muốn tạm thời: %v", name, errclass.Of(err), err)
		}
	}
}
