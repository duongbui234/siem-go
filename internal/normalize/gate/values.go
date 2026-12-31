package gate

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/normalize/parsers/syslog"
	"github.com/duongbui234/siem-go/internal/normalize/parsers/winevent"
)

// span là một địa chỉ IP viết trong dòng: vị trí và giá trị.
type span struct {
	from, to int
	addr     netip.Addr
}

// ipRun khớp một chuỗi ký tự có thể là địa chỉ IP; netip quyết định nó có phải thật không.
var ipRun = regexp.MustCompile(`[0-9A-Fa-f:.]+`)

// ipSpans tìm mọi địa chỉ IP viết nguyên trong line. Dấu chấm câu và dấu hai chấm thừa ở cuối được bỏ, "::" thì giữ.
func ipSpans(line string) []span {
	var out []span
	for _, m := range ipRun.FindAllStringIndex(line, -1) {
		text := line[m[0]:m[1]]
		for strings.HasSuffix(text, ".") || (strings.HasSuffix(text, ":") && !strings.HasSuffix(text, "::")) {
			text = text[:len(text)-1]
		}
		if addr, err := netip.ParseAddr(text); err == nil {
			out = append(out, span{m[0], m[0] + len(text), addr.Unmap()})
		}
	}
	return out
}

// replace thay các đoạn trong swaps (xếp theo vị trí, không chồng nhau) bằng chữ đi kèm.
func replace(line string, spans []span, with func(span) string) string {
	var b strings.Builder
	last := 0
	for _, s := range spans {
		b.WriteString(line[last:s.from])
		b.WriteString(with(s))
		last = s.to
	}
	b.WriteString(line[last:])
	return b.String()
}

// Hai cặp địa chỉ dành cho tài liệu (RFC 5737, RFC 3849) dùng khi thay địa chỉ trong mẫu.
var (
	freshV4 = []netip.Addr{netip.MustParseAddr("192.0.2.77"), netip.MustParseAddr("198.51.100.77")}
	freshV6 = []netip.Addr{netip.MustParseAddr("2001:db8::77"), netip.MustParseAddr("2001:db8::78")}
)

// ipFields là hai trường địa chỉ mà cổng 4 thử đổi.
var ipFields = [2]string{"src_endpoint.ip", "dst_endpoint.ip"}

// checkIPs đổi địa chỉ trong từng dòng mẫu rồi chạy lại: trường nguồn và đích phải đi theo đúng chỗ. Cả hai cùng có và
// khác nhau thì đổi chỗ cho nhau; chỉ có một thì thay bằng địa chỉ lạ. Trường không lấy từ dòng (hằng, hay ghép) lộ ra ở
// đây.
func (r *runner) checkIPs(g *Result, results []parsed) {
	for _, p := range results {
		spans := ipSpans(p.sample.Line)
		var addr [2]netip.Addr
		for i, field := range ipFields {
			text, ok := p.flat[field].(string)
			if !ok {
				continue
			}
			a, err := netip.ParseAddr(text)
			if err != nil || !slices.ContainsFunc(spans, func(s span) bool { return s.addr == a }) {
				g.fail("%s: %s is not an address written in the line", p.label(), field)
				continue
			}
			addr[i] = a
		}
		switch {
		case addr[0].IsValid() && addr[1].IsValid() && addr[0] != addr[1]:
			r.changed(g, p, spans, map[netip.Addr]netip.Addr{addr[0]: addr[1], addr[1]: addr[0]}, [2]netip.Addr{addr[1], addr[0]})
		default:
			for i := range ipFields {
				if !addr[i].IsValid() || (i == 1 && addr[0] == addr[1]) {
					continue
				}
				fresh := pickFresh(addr[i], spans)
				want := addr
				want[i] = fresh
				if i == 0 && addr[1] == addr[0] {
					want[1] = fresh // cùng một chữ trong dòng nên đổi cả hai
				}
				r.changed(g, p, spans, map[netip.Addr]netip.Addr{addr[i]: fresh}, want)
			}
		}
	}
}

// pickFresh trả một địa chỉ cùng họ với old mà dòng chưa có.
func pickFresh(old netip.Addr, spans []span) netip.Addr {
	list := freshV4
	if old.Is6() {
		list = freshV6
	}
	if slices.ContainsFunc(spans, func(s span) bool { return s.addr == list[0] }) {
		return list[1]
	}
	return list[0]
}

// changed chạy lại dòng của p sau khi đổi các địa chỉ theo change và đòi hai trường địa chỉ ra đúng want; địa chỉ không
// hợp lệ trong want nghĩa là trường đó không được xét.
func (r *runner) changed(g *Result, p parsed, spans []span, change map[netip.Addr]netip.Addr, want [2]netip.Addr) {
	var hit []span
	for _, s := range spans {
		if _, ok := change[s.addr]; ok {
			hit = append(hit, s)
		}
	}
	line := replace(p.sample.Line, hit, func(s span) string { return change[s.addr].String() })
	got, err := r.rerun(line, p)
	if err != nil {
		g.fail("%s: not read after changing its addresses: %v", p.label(), err)
		return
	}
	for i, field := range ipFields {
		if !want[i].IsValid() {
			continue
		}
		if text, _ := got[field].(string); text != want[i].String() {
			g.fail("%s: after changing the addresses in the line, %s = %q, want %q", p.label(), field, text, want[i])
		}
	}
}

// rerun chạy lại dòng line, là dòng của p đã bị đổi vài giá trị, và trả đúng sự kiện đứng ở chỗ của p. Số sự kiện khác
// đi là lỗi, vì khi đó không biết cái nào ứng với cái nào.
func (r *runner) rerun(line string, p parsed) (map[string]any, error) {
	events, _, err := r.parse(line, p.sample.ReceivedAt, nil)
	switch {
	case err != nil:
		return nil, err
	case len(events) != p.total:
		return nil, fmt.Errorf("the line gives %d events instead of %d", len(events), p.total)
	}
	return flatten(events[p.child]), nil
}

// processFields là tệp của tiến trình chạy và của tiến trình cha, hai trường mà cổng 4 thử đổi chỗ.
var processFields = [2]string{"process.file.path", "process.parent_process.file.path"}

// freshPath là đường dẫn mà không mẫu nào có, dùng khi sự kiện chỉ có một trong hai tiến trình.
const freshPath = `C:\gate\fresh-process.exe`

// checkProcesses đổi chỗ tiến trình cha và con trong dòng mẫu rồi chạy lại: hai trường phải đổi theo. Chỉ có một trong
// hai, hay hai cái giống nhau, thì thay bằng một đường dẫn lạ. Parser lấy nhầm cha làm con thì mọi luật về tiến trình
// sai mà sự kiện nhìn vẫn đúng.
func (r *runner) checkProcesses(g *Result, results []parsed) {
	for _, p := range results {
		var old [2]string
		for i, field := range processFields {
			old[i], _ = p.flat[field].(string)
		}
		if old[0] == "" && old[1] == "" {
			continue
		}
		want := [2]string{old[1], old[0]}
		if old[0] == "" || old[1] == "" || old[0] == old[1] {
			want = old
			for i := range want {
				if want[i] != "" {
					want[i] = freshPath
				}
			}
		}
		line, ok := rewrite(p.sample.Line, old, want)
		if !ok {
			g.fail("%s: a process path is not written in the line", p.label())
			continue
		}
		got, err := r.rerun(line, p)
		if err != nil {
			g.fail("%s: not read after swapping the process and its parent: %v", p.label(), err)
			continue
		}
		for i, field := range processFields {
			if text, _ := got[field].(string); text != want[i] {
				g.fail("%s: after swapping the process and its parent in the line, %s = %q, want %q", p.label(), field, text, want[i])
			}
		}
	}
}

// xmlEscaper viết một giá trị như nó đứng trong XML của Windows.
var xmlEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")

// rewrite thay cùng lúc mọi chỗ viết old[i] trong line bằng want[i]; giá trị đứng trong XML ở dạng thoát thì thay dạng
// thoát. ok là false khi một giá trị không rỗng không có trong line: trường đó không lấy từ dòng.
func rewrite(line string, old, want [2]string) (string, bool) {
	var pairs [][2]string
	for i := range old {
		if old[i] == "" {
			continue
		}
		from, to := old[i], want[i]
		if !strings.Contains(line, from) {
			from, to = xmlEscaper.Replace(from), xmlEscaper.Replace(to)
			if !strings.Contains(line, from) {
				return "", false
			}
		}
		pairs = append(pairs, [2]string{from, to})
	}
	// Chuỗi dài đứng trước: đường dẫn này là đầu của đường dẫn kia thì chuỗi ngắn không được ăn mất chuỗi dài.
	slices.SortStableFunc(pairs, func(a, b [2]string) int { return len(b[0]) - len(a[0]) })
	var list []string
	for _, p := range pairs {
		list = append(list, p[0], p[1])
	}
	return strings.NewReplacer(list...).Replace(line), true
}

// Các khuôn nhận ra tên người dùng và tên máy viết trong một dòng. Cổng 5 chỉ đòi phần lớn, nên khuôn thiếu hay thừa một
// vài trường hợp không làm một parser đúng bị từ chối.
var (
	userPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(?:user|username|usr|account)[=:]"?([^\s",;()]+)`),
		regexp.MustCompile(`\bfor (?:invalid user )?([^\s()]+) from\b`),
		regexp.MustCompile(`\b[Ii]nvalid user ([^\s()]+) from\b`),
		regexp.MustCompile(`\bsession (?:opened|closed) for user ([^\s()]+)`),
	}
	hostPattern = regexp.MustCompile(`(?i)\b(?:host|hostname|dhost|shost|computer)=\s*"?([^\s",;()]+)`)
	// commandPattern là lệnh trong dòng của sudo.
	commandPattern = regexp.MustCompile(`\bCOMMAND=(.+)$`)
)

// seenValue là một giá trị quan trọng đọc được trong dòng mẫu.
type seenValue struct {
	kind  string // "address", "user", "host", "process"
	value string
}

// valuesIn trả các địa chỉ, tên người dùng, tên máy và tiến trình viết trong dòng, mỗi giá trị một lần. Sự kiện XML của
// Windows được đọc theo tên trường, vì ở đó tên nằm trong thuộc tính chứ không viết thành khoá=giá trị.
func valuesIn(line string, received time.Time) []seenValue {
	var out []seenValue
	add := func(kind, value string) {
		v := seenValue{kind, value}
		if value != "" && value != "-" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	for _, s := range ipSpans(line) {
		add("address", s.addr.String())
	}
	for _, re := range userPatterns {
		for _, m := range re.FindAllStringSubmatch(line, -1) {
			add("user", m[1])
		}
	}
	for _, m := range hostPattern.FindAllStringSubmatch(line, -1) {
		add("host", m[1])
	}
	if m := commandPattern.FindStringSubmatch(line); m != nil {
		add("process", m[1])
	}
	if w, err := winevent.Parse([]byte(line)); err == nil {
		add("host", w.Computer)
		for _, f := range w.Fields {
			switch {
			case strings.HasSuffix(f.Name, "UserName") || f.Name == "User":
				add("user", f.Value)
			case f.Name == "WorkstationName" || f.Name == "QueryName" || strings.HasSuffix(f.Name, "Hostname"):
				add("host", f.Value)
			case strings.HasSuffix(f.Name, "ProcessName") || strings.HasSuffix(f.Name, "Image") || f.Name == "CommandLine":
				add("process", f.Value)
			}
		}
	}
	if syslog.Detect([]byte(line)) != 0 {
		if msg, err := syslog.Parse([]byte(line), time.UTC, received); err == nil {
			add("host", msg.Hostname)
		}
	}
	return out
}

// checkCoverage là cổng 5: ít nhất 80% số giá trị quan trọng của mọi mẫu nằm ở một trường nào đó của sự kiện, kể cả
// unmapped. Xét theo dòng: dòng được tách thì giá trị nằm ở sự kiện con nào cũng tính, vì mỗi con chỉ mang phần của nó.
// Mẫu "chưa có lớp" không tính: ca lớp 0 không được set trường nào (ADR-0050), nên địa chỉ trong một dòng đứt kết nối chỉ
// còn ở raw_data, và đó là điều tệp đã nói. results xếp theo mẫu, các sự kiện của một mẫu đứng liền nhau.
func checkCoverage(g *Result, results []parsed) {
	total, mapped := 0, 0
	var missing []string
	for i := 0; i < len(results); {
		produced := map[string]bool{}
		classed := false
		j := i
		for ; j < len(results) && results[j].number == results[i].number; j++ {
			classed = classed || !noClass(results[j].flat)
			for _, v := range results[j].flat {
				if text, ok := v.(string); ok {
					produced[text] = true
					if a, err := netip.ParseAddr(text); err == nil {
						produced[a.Unmap().String()] = true
					}
				}
			}
		}
		p := results[i]
		i = j
		if !classed {
			continue
		}
		for _, v := range valuesIn(p.visible, p.sample.ReceivedAt) {
			total++
			if produced[v.value] {
				mapped++
				continue
			}
			missing = append(missing, fmt.Sprintf("sample %d: %s %q is in the line but in no field", p.number, v.kind, v.value))
		}
	}
	if mapped*5 >= total*4 {
		return
	}
	g.fail("only %d of %d addresses, users, hosts and processes are mapped; at least 80%% must be", mapped, total)
	for _, m := range missing {
		g.fail("%s", m)
	}
}

// junkCount là số dòng rác của cổng 4 (ADR-0032).
const junkCount = 50

// junk trả junkCount dòng vô nghĩa, giống nhau ở mọi lần chạy: chuỗi ngẫu nhiên, header syslog của một chương trình lạ,
// JSON, khoá=giá trị, một dòng rất dài, và một sự kiện Windows của kênh Application mang mã đăng nhập (ai trên máy cũng
// ghi được sự kiện như vậy, nên parser đọc nó thành đăng nhập là parser bị giả). Parser đọc được bất kỳ dòng nào trong đó là parser nhận bừa.
func junk() []string {
	out := make([]string, junkCount)
	for i := range out {
		sum := sha256.Sum256([]byte{byte(i)})
		blob := base64.StdEncoding.EncodeToString(sum[:])
		switch i % 6 {
		case 0:
			out[i] = blob
		case 1:
			out[i] = "<14>1 2026-01-02T03:04:05Z zz-host zz-junk 7 - - " + blob
		case 2:
			out[i] = fmt.Sprintf(`{"msg":%q,"ip":"192.0.2.1","user":"zz"}`, blob)
		case 3:
			out[i] = "user=zz src=192.0.2.1 status=ok note=" + blob
		case 4:
			out[i] = strings.Repeat(blob, 100)
		default:
			out[i] = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='zz-junk'/>" +
				"<EventID>4624</EventID><Channel>Application</Channel></System><EventData><Data Name='IpAddress'>192.0.2.1</Data>" +
				"<Data Name='TargetUserName'>" + blob + "</Data></EventData></Event>"
		}
	}
	return out
}
