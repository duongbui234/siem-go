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
		if !p.ok {
			continue
		}
		spans := ipSpans(p.sample.Line)
		var addr [2]netip.Addr
		for i, field := range ipFields {
			text, ok := p.flat[field].(string)
			if !ok {
				continue
			}
			a, err := netip.ParseAddr(text)
			if err != nil || !slices.ContainsFunc(spans, func(s span) bool { return s.addr == a }) {
				g.fail("sample %d: %s is not an address written in the line", p.number, field)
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
	ev, err := r.parse(line, p.sample.ReceivedAt, nil)
	if err != nil {
		g.fail("sample %d: not read after changing its addresses: %v", p.number, err)
		return
	}
	got := flatten(ev)
	for i, field := range ipFields {
		if !want[i].IsValid() {
			continue
		}
		if text, _ := got[field].(string); text != want[i].String() {
			g.fail("sample %d: after changing the addresses in the line, %s = %q, want %q", p.number, field, text, want[i])
		}
	}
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
)

// seenValue là một giá trị quan trọng đọc được trong dòng mẫu.
type seenValue struct {
	kind  string // "address", "user", "host"
	value string
}

// valuesIn trả các địa chỉ, tên người dùng và tên máy viết trong dòng, mỗi giá trị một lần.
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
	if syslog.Detect([]byte(line)) != 0 {
		if msg, err := syslog.Parse([]byte(line), time.UTC, received); err == nil {
			add("host", msg.Hostname)
		}
	}
	return out
}

// checkCoverage là cổng 5: ít nhất 80% số giá trị quan trọng của mọi mẫu nằm ở một trường nào đó của sự kiện, kể cả
// unmapped.
func checkCoverage(g *Result, results []parsed) {
	total, mapped := 0, 0
	var missing []string
	for _, p := range results {
		if !p.ok {
			continue
		}
		produced := map[string]bool{}
		for _, v := range p.flat {
			if text, ok := v.(string); ok {
				produced[text] = true
				if a, err := netip.ParseAddr(text); err == nil {
					produced[a.Unmap().String()] = true
				}
			}
		}
		for _, v := range valuesIn(p.sample.Line, p.sample.ReceivedAt) {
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
	g.fail("only %d of %d addresses, users and hosts are mapped; at least 80%% must be", mapped, total)
	for _, m := range missing {
		g.fail("%s", m)
	}
}

// junkCount là số dòng rác của cổng 4 (ADR-0032).
const junkCount = 50

// junk trả junkCount dòng vô nghĩa, giống nhau ở mọi lần chạy: chuỗi ngẫu nhiên, header syslog của một chương trình lạ,
// JSON, khoá=giá trị và một dòng rất dài. Parser đọc được bất kỳ dòng nào trong đó là parser nhận bừa.
func junk() []string {
	out := make([]string, junkCount)
	for i := range out {
		sum := sha256.Sum256([]byte{byte(i)})
		blob := base64.StdEncoding.EncodeToString(sum[:])
		switch i % 5 {
		case 0:
			out[i] = blob
		case 1:
			out[i] = "<14>1 2026-01-02T03:04:05Z zz-host zz-junk 7 - - " + blob
		case 2:
			out[i] = fmt.Sprintf(`{"msg":%q,"ip":"192.0.2.1","user":"zz"}`, blob)
		case 3:
			out[i] = "user=zz src=192.0.2.1 status=ok note=" + blob
		default:
			out[i] = strings.Repeat(blob, 100)
		}
	}
	return out
}
