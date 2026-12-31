//go:build integration

package dashboard_test

// Bài thử của nội dung đi kèm (ticket 23, 46, 47): sáu trang trong content/dashboards và ba trang hồ sơ trong
// content/profiles chạy trên dữ liệu của loggen, đã qua parser đi kèm và nằm trong ClickHouse thật, qua đúng đường đọc mà
// api dùng. Một câu gõ sai trường, một phép gom kho không
// làm được, hay một parser đổi tên trường đều lộ ở đây chứ không phải lúc người trực mở trang.

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io/fs"
	"log/slog"
	"math/rand/v2"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/dashboard"
	"github.com/duongbui234/siem-go/internal/loggen"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/search"
	"github.com/duongbui234/siem-go/internal/sink/row"
	"github.com/duongbui234/siem-go/internal/storage"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// noAudit là sổ kiểm toán bỏ đi: bài này thử câu của trang, việc kiểm toán đã có bài riêng.
type noAudit struct{}

// Record không làm gì.
func (noAudit) Record(context.Context, audit.Entry) error { return nil }

// feed là một loại nguồn của loggen và cách một người cài khai nó: mỗi loại log một nguồn, với parser hợp nó.
type feed struct {
	source loggen.Source
	name   string
	parser string
}

// feeds là bốn loại log loggen sinh nhiễu nền.
var feeds = []feed{
	{loggen.SSHD{}, "bastion", "sshd"},
	{loggen.Nginx{}, "web", "nginx"},
	{loggen.Sysmon{}, "may-tram", "windows"},
	{loggen.Firewall{}, "tuong-lua", "cef"},
}

// loggenRows sinh dữ liệu như loggen đã chạy 23 giờ qua: nhiễu nền của bốn nguồn cộng ba đợt của mỗi kịch bản tấn công,
// cùng một hạt giống nên lần nào cũng như nhau (chỉ giờ là tính từ now). Dòng đi qua parser đi kèm như normalizer chạy,
// rồi thành dòng của kho.
//
// loggen không sinh đăng nhập Windows (mã 4624, 4625), nên bài này thêm các dòng đó từ tệp mẫu của parser, đổi giờ về
// một giờ trước; thiếu chúng thì các ô đăng nhập của trang Windows không được thử.
//
// Trả thêm tên một máy bastion, một máy web và một máy Windows có trong dữ liệu, cho phép thử biến của trang.
func loggenRows(t *testing.T, now time.Time) (rows []row.Row, bastion, web, win string) {
	t.Helper()
	rng := rand.New(rand.NewPCG(23, 1)) //nolint:gosec // G404: dữ liệu thử, cần lặp lại được
	var records []loggen.Record
	const noise = 6000
	step := 23 * time.Hour / noise
	for i := range noise {
		at := now.Add(-23*time.Hour + time.Duration(i)*step)
		records = append(records, feeds[i%len(feeds)].source.Next(at, rng))
	}
	for _, hoursAgo := range []time.Duration{20, 9, 2} {
		for _, s := range loggen.DefaultScenarios() {
			records = append(records, s.Build(now.Add(-hoursAgo*time.Hour), rng)...)
		}
	}
	lines := map[loggen.Kind][][]byte{}
	var encoder loggen.RFC5424
	for _, r := range records {
		lines[r.Kind] = append(lines[r.Kind], encoder.Encode(nil, r))
		switch {
		case r.Kind == loggen.KindSSHD && bastion == "":
			bastion = r.Host
		case r.Kind == loggen.KindNginx && web == "":
			web = r.Host
		case r.Kind == loggen.KindSysmon && win == "":
			win = r.Host
		}
	}
	// Vài dòng sshd không ca nào nhận, để hai ô "dòng đọc không được" có số mà vẫn bắt được câu gõ sai. Phải tự chèn:
	// từ ADR-0050 dữ liệu của loggen không còn dòng hỏng nào, dòng sshd không phải đăng nhập là "chưa có lớp".
	strange := []byte("<86>1 " + now.Add(-time.Hour).Format(time.RFC3339) + " " + bastion + " sshd 811 - - dong khong ca nao nhan")
	for range 5 {
		lines[loggen.KindSSHD] = append(lines[loggen.KindSSHD], strange)
	}
	// Kịch bản còn sinh hai loại không có nhiễu nền. Sự kiện Security đi cùng nguồn với Sysmon, như một máy Windows thật
	// gửi cả hai kênh qua một kết nối; dòng sudo là một nguồn linux-auth riêng.
	lines[loggen.KindSysmon] = append(lines[loggen.KindSysmon], lines[loggen.KindWindows]...)
	lines[loggen.KindSysmon] = append(lines[loggen.KindSysmon], windowsLogons(t, &encoder, now.Add(-time.Hour))...)
	sends := []struct {
		kind         loggen.Kind
		name, parser string
	}{{loggen.KindLinuxAuth, "may-chu", "linux-auth"}}
	for _, f := range feeds {
		sends = append(sends, struct {
			kind         loggen.Kind
			name, parser string
		}{f.source.Kind(), f.name, f.parser})
	}
	var n uint64
	for _, f := range sends {
		tried, err := normalize.TrialShipped(t.Context(), f.parser, f.name, time.UTC, now, lines[f.kind])
		if err != nil {
			t.Fatalf("parser %s: %v", f.parser, err)
		}
		for _, line := range tried {
			ev := line.Event
			if ev == nil {
				continue
			}
			// Lượt thử cho mọi dòng cùng một mã sự kiện và một bản cài giả; kho bỏ trùng theo mã nên mỗi dòng cần mã riêng.
			n++
			id := make([]byte, 16)
			binary.BigEndian.PutUint64(id[8:], n)
			ev.EventId, ev.InstallId = id, testkit.InstallID[:]
			ev.ExpiresAt = timestamppb.New(now.Add(30 * 24 * time.Hour))
			value, err := proto.Marshal(ev)
			if err != nil {
				t.Fatal(err)
			}
			r, err := row.Decode(value, row.Position{Offset: int64(n)}, testkit.InstallGate()) //nolint:gosec // G115: vài nghìn
			if err != nil {
				t.Fatalf("event-sink không nhận dòng của %s: %v", f.name, err)
			}
			rows = append(rows, r)
		}
	}
	return rows, bastion, web, win
}

// sampleTime là giờ sự kiện trong XML của một dòng mẫu Windows.
var sampleTime = regexp.MustCompile(`SystemTime='[^']*'`)

// windowsLogons trả các dòng đăng nhập được và hỏng (mã 4624, 4625) của tệp mẫu kênh Security, giờ sự kiện đổi thành at,
// mỗi dòng gói trong syslog như mọi dòng khác của bài. Không tìm được dòng nào thì làm hỏng bài: khi đó tệp mẫu đã đổi và
// các ô đăng nhập sẽ rỗng mà không rõ vì sao.
func windowsLogons(t *testing.T, encoder *loggen.RFC5424, at time.Time) [][]byte {
	t.Helper()
	raw, err := fs.ReadFile(content.Parsers, "parsers/samples/windows-security.ndjson")
	if err != nil {
		t.Fatal(err)
	}
	var out [][]byte
	for text := range strings.SplitSeq(strings.TrimSpace(string(raw)), "\n") {
		var sample struct{ Line string }
		if err := json.Unmarshal([]byte(text), &sample); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(sample.Line, "<EventID>4624</EventID>") && !strings.Contains(sample.Line, "<EventID>4625</EventID>") {
			continue
		}
		message := sampleTime.ReplaceAllString(sample.Line, "SystemTime='"+at.UTC().Format(time.RFC3339)+"'")
		out = append(out, encoder.Encode(nil, loggen.Record{
			Time: at, Host: "WIN-01", App: "windows", Facility: loggen.FacilityLocal7, Severity: loggen.SeverityInfo,
			Kind: loggen.KindSysmon, Message: message,
		}))
	}
	if len(out) == 0 {
		t.Fatal("tệp mẫu windows-security không còn dòng đăng nhập nào")
	}
	return out
}

// hasNumbers báo ô có số để vẽ. Đếm dòng chưa đủ: ô số trên kho rỗng vẫn trả một dòng "0", và timechart không khớp gì
// vẫn trả đủ các ô giờ toàn 0. Vì vậy ô số cần con số đầu khác 0, ô đường cần ít nhất một điểm khác 0.
func hasNumbers(p dashboard.Panel) bool {
	zero := func(v string) bool { return strings.Trim(v, "0") == "" }
	switch p.Spec.Viz {
	case dashboard.VizNumber:
		return len(p.Rows) == 1 && !zero(p.Rows[0][0])
	case dashboard.VizLine:
		return slices.ContainsFunc(p.Rows, func(r []string) bool {
			return slices.ContainsFunc(r[1:], func(v string) bool { return !zero(v) })
		})
	case dashboard.VizBar, dashboard.VizTable, dashboard.VizMap:
		return len(p.Rows) > 0
	case dashboard.VizAttack:
		// Ô không có câu truy vấn: lưới do trang web dựng từ bàn đọc độ phủ, bài của web kiểm.
		return true
	}
	return false
}

// seedSeen đặt bảng first_seen như đã gom bù xong từ 30 ngày trước now, để các ô đọc lịch sử lần đầu thấy của trang hồ
// sơ có số: địa chỉ dst là đích từ 20 ngày trước, hai người có địa chỉ đã dùng. Tên miền không có dòng nào, nên mọi tên
// trong dữ liệu là "mới thấy".
func seedSeen(t *testing.T, db string, now time.Time, dst string) {
	t.Helper()
	at := func(days int) string {
		return "'" + now.AddDate(0, 0, -days).Format("2006-01-02 15:04:05.000") + "'"
	}
	values := []string{
		"('_since', '_init', " + at(40) + ", " + at(40) + ")", "('_since', '_ready', " + at(40) + ", " + at(40) + ")",
		"('_since', 'domain', " + at(30) + ", " + at(1) + ")", "('_since', 'dst_ip', " + at(30) + ", " + at(1) + ")",
		"('_since', 'user_ip', " + at(30) + ", " + at(1) + ")",
		"('dst_ip', toString(toIPv6('" + dst + "')), " + at(20) + ", " + at(1) + ")",
		"('user_ip', 'root\x1f::ffff:10.0.1.5', " + at(20) + ", " + at(1) + ")",
		"('user_ip', 'linh\x1f::ffff:10.0.1.6', " + at(2) + ", " + at(1) + ")",
	}
	testkit.ClickHouseExec(t, "INSERT INTO "+db+".first_seen VALUES "+strings.Join(values, ", "))
}

// connection trả địa chỉ nguồn và địa chỉ đích của dòng đầu tiên có đủ cả hai. loggen rút địa chỉ ngẫu nhiên, nên lấy
// từ chính dữ liệu thay vì ghi cứng: nguồn thì chắc chắn "nối tới" một nơi, đích thì chắc chắn được một nơi "nối tới".
func connection(t *testing.T, rows []row.Row) (src, dst string) {
	t.Helper()
	for _, r := range rows {
		cols := r.Event().GetColumns()
		from, fromOK := netip.AddrFromSlice(cols.GetSrcIp())
		to, toOK := netip.AddrFromSlice(cols.GetDstIp())
		if fromOK && toOK {
			return from.Unmap().String(), to.Unmap().String()
		}
	}
	t.Fatal("dữ liệu loggen không còn dòng nào có cả địa chỉ nguồn lẫn đích")
	return "", ""
}

// mayBeEmpty là những ô mà trên dữ liệu này không có số là đúng, kèm vì sao. Ô ngoài danh sách phải có số (hasNumbers):
// nhờ vậy một câu lặng lẽ không khớp gì làm bài đỏ.
var mayBeEmpty = map[string]string{
	"tong-quan/Theo quốc gia của địa chỉ nguồn": "bài không nạp tệp GeoIP, nên không sự kiện nào có nước",
	"dang-nhap/Lần hỏng theo quốc gia":          "như trên",
	"may-chu-web/Yêu cầu theo quốc gia":         "như trên",
	"mang/Đích theo quốc gia":                   "như trên",
}

// TestBuiltinDashboards: mỗi ô của sáu trang đi kèm chạy xong trên dữ liệu loggen, không lỗi, và có số trừ những ô nêu
// trong mayBeEmpty; điền biến thì trang vẫn chạy. Ba trang hồ sơ chạy cho vài thực thể có trong dữ liệu: ô nào cũng phải
// xong, và phải có số ở ít nhất một thực thể, để một câu gõ sai không trốn được sau một thực thể vắng việc.
func TestBuiltinDashboards(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	rows, bastion, web, win := loggenRows(t, now)

	db := chtest.Database(t)
	ins, err := chquery.OpenInserter(chtest.Config(db, "siem_writer"))
	if err != nil {
		t.Fatalf("OpenInserter: %v", err)
	}
	defer func() { _ = ins.Close() }()
	if err := ins.Insert(t.Context(), row.Table, "loggen", row.Columns(rows)); err != nil {
		t.Fatalf("Insert: %v", err)
	}
	client, err := chquery.Open(t.Context(), chtest.Config(db, "siem_search"))
	if err != nil {
		t.Fatalf("chquery.Open: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	kept := storage.NewEvents(client)
	limits := search.DefaultLimits(install.Single)

	pages, err := dashboard.Load(content.Dashboards, "dashboards")
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, p := range pages {
		ids = append(ids, p.ID)
	}
	if want := []string{"dang-nhap", "mang", "may-chu-web", "nguon-log", "tong-quan", "windows"}; !slices.Equal(ids, want) {
		t.Fatalf("trang đi kèm = %v, muốn %v", ids, want)
	}
	profiles, err := dashboard.LoadProfiles(content.Profiles, "profiles")
	if err != nil {
		t.Fatal(err)
	}
	svc, err := dashboard.New(dashboard.Config{
		Pages: pages, Profiles: profiles,
		Reader: search.Reader{Store: query.Store{Scanner: kept, Aggregator: kept.ForSearch(nil)}, Limits: limits},
		Seen:   kept,
		Audit:  noAudit{}, Lane: max(1, limits.Running-1),
		Log: slog.New(slog.DiscardHandler), Metrics: prometheus.NewRegistry(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	who := auth.UserPrincipal(auth.User{Login: "truc-1"}, auth.NewRole(auth.RoleAnalyst, nil, nil, true))

	// ask mở trang cho tới khi không ô nào còn "đang tính"; open mở một trang bảng số.
	ask := func(t *testing.T, req dashboard.Request) dashboard.Result {
		t.Helper()
		for {
			res, err := svc.View(t.Context(), who, req, dashboard.Origin{})
			if err != nil {
				t.Fatal(err)
			}
			if !slices.ContainsFunc(res.Panels, func(p dashboard.Panel) bool { return p.State == dashboard.StatePending }) {
				return res
			}
		}
	}
	open := func(t *testing.T, page string, vars map[string]string) dashboard.Result {
		t.Helper()
		return ask(t, dashboard.Request{Page: page, Vars: vars})
	}

	unused := map[string]bool{}
	for name := range mayBeEmpty {
		unused[name] = true
	}
	for _, p := range pages {
		for _, panel := range open(t, p.ID, nil).Panels {
			name := p.ID + "/" + panel.Spec.Title
			if panel.State != dashboard.StateDone || len(panel.Partial) > 0 {
				t.Errorf("%s: %s %s %s, cờ %v", name, panel.State, panel.ErrorCode, panel.ErrorText, panel.Partial)
				continue
			}
			delete(unused, name)
			// Ô bản đồ phải đọc trường GeoIP: trang web dựa vào đó để hiện liên kết ghi công DB-IP (CC BY 4.0).
			if panel.Spec.Viz == dashboard.VizMap && !panel.Plan.ReadsGeo() {
				t.Errorf("%s: bản đồ mà câu không đọc trường GeoIP, trang sẽ thiếu ghi công", name)
			}
			if _, ok := mayBeEmpty[name]; ok {
				continue
			}
			if !hasNumbers(panel) {
				t.Errorf("%s: không có số (%v)", name, panel.Rows)
			}
		}
	}
	for name := range unused {
		t.Errorf("mayBeEmpty nêu ô không có: %s", name)
	}

	for page, vars := range map[string]map[string]string{
		"dang-nhap":   {"may": bastion, "ai": "root"},
		"may-chu-web": {"may": web},
		"mang":        {"ip": "10.0.1.5"},
		"windows":     {"may": win, "ai": "linh"},
	} {
		for _, panel := range open(t, page, vars).Panels {
			if panel.State != dashboard.StateDone {
				t.Errorf("%s với %v, ô %q: %s %s %s", page, vars, panel.Spec.Title, panel.State, panel.ErrorCode, panel.ErrorText)
			}
		}
	}

	src, dst := connection(t, rows)
	seedSeen(t, db, now, dst)
	entities := map[string][]string{
		"may":   {bastion, web, win},
		"nguoi": {"root", "linh"},
		"ip":    {src, dst},
	}
	for _, p := range profiles {
		values, ok := entities[p.ID]
		if !ok {
			t.Fatalf("trang hồ sơ %q chưa có thực thể để thử", p.ID)
		}
		filled := map[string]bool{}
		for _, value := range values {
			res := ask(t, dashboard.Request{Page: p.ID, Profile: true, Vars: map[string]string{"v": value}})
			for _, panel := range res.Panels {
				if panel.State != dashboard.StateDone || len(panel.Partial) > 0 {
					t.Errorf("hồ sơ %s của %s, ô %q: %s %s %s, cờ %v",
						p.ID, value, panel.Spec.Title, panel.State, panel.ErrorCode, panel.ErrorText, panel.Partial)
					continue
				}
				if hasNumbers(panel) {
					filled[panel.Spec.Title] = true
				}
			}
		}
		for _, panel := range p.Panels {
			if !filled[panel.Title] {
				t.Errorf("hồ sơ %s: ô %q không có số ở thực thể nào trong %v", p.ID, panel.Title, values)
			}
		}
	}
}
