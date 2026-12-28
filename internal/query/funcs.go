package query

import (
	"encoding/base64"
	"math"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/net/publicsuffix"
)

// Tệp này là bảng hàm của ngôn ngữ (ADR-0033). Bảng là nguồn duy nhất: bộ biên dịch tra tên và số tham số ở đây, trang
// tra cứu /help/query dựng từ đây, và TestQueryDocs_MatchCode so nó với tài liệu. Hằng được kiểm lúc biên dịch, nên
// câu sai báo ngay kèm vị trí thay vì ra cột rỗng.

// maxText là số byte tối đa của chữ một hàm sinh ra. Quá thì cắt ở ranh giới ký tự và kết quả mang cờ (INV-10).
const maxText = 8 << 10

// Call là một lời gọi hàm, cùng những gì đã dựng sẵn từ hằng của nó lúc biên dịch.
type Call struct {
	Args   []Node
	fn     *function
	re     *regexp.Regexp // match, regex_extract, regex_replace: mẫu đã hạ A–Z
	prefix netip.Prefix   // cidr_match
	group  int            // regex_extract
	pieces []string       // regex_replace: mẫu thay đã cắt, mỗi mảnh nhắc nhiều nhất một nhóm
}

// Name trả tên hàm như viết trong câu.
func (c *Call) Name() string { return c.fn.name }

// function là một dòng của bảng hàm.
type function struct {
	name, sig, doc string // doc bằng tiếng Việt, cho trang tra cứu
	min, max       int    // số tham số; max < 0 là không trần
	boolean        bool   // trả "true" hay "false", nên đứng một mình được trong where
	clock          bool   // đọc giờ hay múi giờ của lần chạy; luật chưa dùng được
	// patternArg là vị trí tham số mẫu regex, 0 khi hàm không có (không hàm nào nhận mẫu làm tham số đầu).
	patternArg int
	// check kiểm hằng và dựng sẵn vào c; sai thì trả vị trí tham số (từ 0) và câu lỗi. nil: không có gì để kiểm.
	check func(c *Call) (arg int, msg string)
	eval  func(e *env, r *Row, c *Call) string
}

// isPattern báo tham số thứ i là mẫu regex: viết thành chuỗi thì đọc theo luật của "=~".
func (f *function) isPattern(i int) bool { return f.patternArg != 0 && i == f.patternArg }

// Function là một hàm như trang tra cứu hiện.
type Function struct{ Name, Signature, Meaning string }

// Functions trả mọi hàm, theo tên.
func Functions() []Function {
	out := make([]Function, len(functions))
	for i, f := range functions {
		out[i] = Function{Name: f.name, Signature: f.sig, Meaning: f.doc}
	}
	slices.SortFunc(out, func(a, b Function) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// lookupFunction tra một tên hàm; phân biệt hoa thường như tên trường.
func lookupFunction(name string) *function {
	for i := range functions {
		if functions[i].name == name {
			return &functions[i]
		}
	}
	return nil
}

// arg tính tham số thứ i.
func (c *Call) arg(e *env, r *Row, i int) string { return e.eval(c.Args[i], r) }

// numbers trả phép kiểm đòi các tham số ở vị trí at, khi viết thành hằng, phải là số.
func numbers(at ...int) func(*Call) (int, string) {
	return func(c *Call) (int, string) {
		for _, i := range at {
			if i >= len(c.Args) {
				continue
			}
			if l, ok := c.Args[i].(*Lit); ok && !isNumber(l.Value) {
				return i, "expected a number here"
			}
		}
		return -1, ""
	}
}

// constant trả giá trị của tham số i khi nó là hằng.
func (c *Call) constant(i int) (string, bool) {
	l, ok := c.Args[i].(*Lit)
	if !ok {
		return "", false
	}
	return l.Value, true
}

// wholeNumber trả giá trị của tham số i khi nó là hằng số nguyên trong [lo, hi].
func (c *Call) wholeNumber(i, lo, hi int) (int, bool) {
	v, ok := c.constant(i)
	if !ok {
		return 0, false
	}
	n, err := strconv.Atoi(v)
	return n, err == nil && n >= lo && n <= hi
}

// compilePattern kiểm và biên dịch mẫu regex ở tham số i, cùng cách gập và cùng trần với "=~".
func (c *Call) compilePattern(i int) (int, string) {
	// Đòi chuỗi trong ngoặc: một số viết trần đọc lại theo luật khác chuỗi mẫu, và gần như chắc là gõ nhầm.
	l, ok := c.Args[i].(*Lit)
	if !ok || l.Number {
		return i, "the pattern must be a constant string"
	}
	pattern := l.Value
	if len(pattern) > maxPattern {
		return i, "the pattern is longer than 1024 bytes"
	}
	x, err := newRegex(0, pattern)
	if err != nil {
		return i, "invalid regular expression: " + err.Error()
	}
	c.re = x.re
	return -1, ""
}

// integer đổi một giá trị thành số nguyên, bỏ phần lẻ; ok = false khi không phải số.
func integer(v string) (int, bool) {
	if !isNumber(v) {
		return 0, false
	}
	n := number(v)
	// Chỉ số xa hơn mọi chữ của một sự kiện; chặn để đổi sang int không tràn.
	return int(max(-1<<30, min(n, 1<<30))), true
}

// own trả part, một đoạn cắt ra từ whole, dưới dạng chuỗi có vùng nhớ riêng. Chuỗi con của Go dùng chung vùng nhớ với
// chuỗi gốc, mà bảng kết quả và nhóm của stats giữ giá trị rồi chỉ tính trần theo độ dài của nó: giữ sáu byte cắt từ
// dòng log 64 KiB là giữ cả 64 KiB (INV-10). Đoạn dài bằng cả chuỗi thì không chép, vì không ghim thêm gì.
func own(whole, part string) string {
	if len(part) == len(whole) {
		return part
	}
	return strings.Clone(part)
}

// splitReplacement cắt mẫu thay của regex_replace ngay trước mỗi "$" nhắc tới nhóm, để mỗi mảnh nở ra nhiều nhất một
// lần chỗ khớp. Regexp.ExpandString dựng cả kết quả rồi mới trả, nên đưa nguyên mẫu "$0$0$0…" cho nó là dựng hàng trăm
// MB trước khi kịp cắt. Đưa từng mảnh thì ra đúng chuỗi đó, vì ExpandString đọc mẫu từ trái sang phải và không tên
// nhóm nào chứa "$"; riêng "$$" là một dấu đô-la nên không được cắt đôi.
func splitReplacement(with string) []string {
	var pieces []string
	start := 0
	for i := 0; i < len(with); i++ {
		switch {
		case with[i] != '$':
		case i+1 < len(with) && with[i+1] == '$':
			i++
		case i > start:
			pieces = append(pieces, with[start:i])
			start = i
		}
	}
	return append(pieces, with[start:])
}

// limit cắt s còn maxText byte ở ranh giới ký tự và đánh dấu lần chạy khi phải cắt.
func (e *env) limit(s string) string {
	if len(s) <= maxText {
		return s
	}
	e.cut = true
	end := maxText
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return own(s, s[:end])
}

// parseTime đọc một giờ viết theo RFC 3339 hay số giây Unix.
func parseTime(v string) (time.Time, bool) {
	if isNumber(v) {
		sec, frac := math.Modf(number(v))
		return time.Unix(int64(sec), int64(frac*1e9)), true
	}
	t, err := time.Parse(time.RFC3339Nano, v)
	return t, err == nil
}

// local đổi giờ ở tham số i sang múi giờ của lần chạy.
func (c *Call) local(e *env, r *Row, i int) (time.Time, bool) {
	t, ok := parseTime(c.arg(e, r, i))
	if !ok {
		return time.Time{}, false
	}
	if e.zone == nil {
		return t.UTC(), true
	}
	return t.In(e.zone), true
}

// privateAddr báo a là địa chỉ nội bộ: RFC 1918, fc00::/7, loopback hay link-local.
func privateAddr(a netip.Addr) bool { return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() }

// upperASCII nâng a–z, giữ mọi byte khác (như lowerASCII).
func upperASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'a' <= c && c <= 'z' {
			b[i] = c - 'a' + 'A'
		}
	}
	return string(b)
}

// runeSlice trả đoạn của s bắt đầu ở ký tự from (âm: tính từ cuối), dài length ký tự; length < 0 là tới hết. Byte hỏng
// tính một ký tự và được giữ nguyên. Không cấp phát, vì chạy trên từng dòng.
func runeSlice(s string, from, length int) string {
	if from < 0 {
		from = max(0, utf8.RuneCountInString(s)+from)
	}
	start, end := len(s), len(s)
	n := 0
	for i := range s {
		if n == from {
			start = i
			if length < 0 {
				break
			}
		}
		if n >= from && n-from == length {
			end = i
			break
		}
		n++
	}
	return s[start:end]
}

// replaceAll thay mọi old trong s bằng with, dừng dựng khi đã quá maxText: s 64 KiB thay một byte bằng 8 KiB sẽ thành
// nửa GB nếu dựng hết rồi mới cắt.
func replaceAll(s, old, with string) string {
	var b strings.Builder
	for b.Len() <= maxText {
		i := strings.Index(s, old)
		if i < 0 {
			b.WriteString(s)
			break
		}
		b.WriteString(s[:i])
		b.WriteString(with)
		s = s[i+len(old):]
	}
	return b.String()
}

// strftimeDirectives là các dãy %x mà strftime hiểu.
const strftimeDirectives = "YmdHMSja%"

// strftime viết t theo format đã kiểm.
func strftime(t time.Time, format string) string {
	var b strings.Builder
	for i := 0; i < len(format) && b.Len() <= maxText; i++ {
		if format[i] != '%' {
			b.WriteByte(format[i])
			continue
		}
		i++
		switch format[i] {
		case 'Y':
			b.WriteString(t.Format("2006"))
		case 'm':
			b.WriteString(t.Format("01"))
		case 'd':
			b.WriteString(t.Format("02"))
		case 'H':
			b.WriteString(t.Format("15"))
		case 'M':
			b.WriteString(t.Format("04"))
		case 'S':
			b.WriteString(t.Format("05"))
		case 'j':
			b.WriteString(t.Format("002"))
		case 'a':
			b.WriteString(t.Format("Mon"))
		case '%':
			b.WriteByte('%')
		}
	}
	return b.String()
}

// dateUnits là các đơn vị của date_diff. Một ngày là 24 giờ, không theo lịch.
var dateUnits = map[string]time.Duration{"second": time.Second, "minute": time.Minute, "hour": time.Hour, "day": 24 * time.Hour}

// functions là bảng hàm.
var functions = []function{
	{
		name: "if", sig: "if(đk, a, b)", doc: "a khi điều kiện đúng, không thì b", min: 3, max: 3,
		eval: func(e *env, r *Row, c *Call) string {
			if c.arg(e, r, 0) == trueText {
				return c.arg(e, r, 1)
			}
			return c.arg(e, r, 2)
		},
	},
	{
		name: "case", sig: "case(đk1, v1, …[, mặc_định])", doc: "giá trị đi sau điều kiện đúng đầu tiên; không điều kiện nào đúng thì mặc định, không có mặc định thì thiếu", min: 2, max: -1,
		eval: func(e *env, r *Row, c *Call) string {
			for i := 0; i+1 < len(c.Args); i += 2 {
				if c.arg(e, r, i) == trueText {
					return c.arg(e, r, i+1)
				}
			}
			if len(c.Args)%2 == 1 {
				return c.arg(e, r, len(c.Args)-1)
			}
			return ""
		},
	},
	{
		name: "coalesce", sig: "coalesce(a, …)", doc: "giá trị đầu tiên không thiếu", min: 1, max: -1,
		eval: func(e *env, r *Row, c *Call) string {
			for i := range c.Args {
				if v := c.arg(e, r, i); v != "" {
					return v
				}
			}
			return ""
		},
	},
	{
		name: "isnull", sig: "isnull(x)", doc: "đúng khi x thiếu", min: 1, max: 1, boolean: true,
		eval: func(e *env, r *Row, c *Call) string { return boolean(c.arg(e, r, 0) == "") },
	},
	{
		name: "tonumber", sig: "tonumber(x)", doc: "x viết lại thành số; không đổi được thì thiếu, không ra 0", min: 1, max: 1,
		eval: func(e *env, r *Row, c *Call) string {
			if v := c.arg(e, r, 0); isNumber(v) {
				return formatNumber(number(v))
			}
			return ""
		},
	},
	{
		name: "tostring", sig: "tostring(x)", doc: "x như một chuỗi", min: 1, max: 1,
		eval: func(e *env, r *Row, c *Call) string { return c.arg(e, r, 0) },
	},
	{
		name: "lower", sig: "lower(s)", doc: "hạ A–Z, giữ mọi ký tự khác", min: 1, max: 1,
		eval: func(e *env, r *Row, c *Call) string { return lowerASCII(c.arg(e, r, 0)) },
	},
	{
		name: "upper", sig: "upper(s)", doc: "nâng a–z, giữ mọi ký tự khác", min: 1, max: 1,
		eval: func(e *env, r *Row, c *Call) string { return upperASCII(c.arg(e, r, 0)) },
	},
	{
		name: "len", sig: "len(s)", doc: "số ký tự; byte hỏng tính một", min: 1, max: 1,
		eval: func(e *env, r *Row, c *Call) string {
			v := c.arg(e, r, 0)
			if v == "" {
				return ""
			}
			return strconv.Itoa(utf8.RuneCountInString(v))
		},
	},
	{
		name: "substr", sig: "substr(s, từ[, dài])", doc: "đoạn bắt đầu ở ký tự thứ từ (đếm từ 0, âm tính từ cuối), dài tối đa dài ký tự", min: 2, max: 3,
		check: numbers(1, 2),
		eval: func(e *env, r *Row, c *Call) string {
			s := c.arg(e, r, 0)
			from, ok := integer(c.arg(e, r, 1))
			if !ok {
				return ""
			}
			length := -1
			if len(c.Args) == 3 {
				if length, ok = integer(c.arg(e, r, 2)); !ok || length < 0 {
					return ""
				}
			}
			return own(s, runeSlice(s, from, length))
		},
	},
	{
		name: "replace", sig: "replace(s, cũ, mới)", doc: "thay mọi chỗ có chuỗi cũ bằng chuỗi mới; cũ rỗng thì giữ nguyên", min: 3, max: 3,
		eval: func(e *env, r *Row, c *Call) string {
			s, old := c.arg(e, r, 0), c.arg(e, r, 1)
			if old == "" {
				return s
			}
			return e.limit(replaceAll(s, old, c.arg(e, r, 2)))
		},
	},
	{
		name: "split", sig: "split(s, ngăn, i)", doc: "phần thứ i (đếm từ 0, âm tính từ cuối) khi cắt s ở chuỗi ngăn; ngoài khoảng là thiếu", min: 3, max: 3,
		check: numbers(2),
		eval: func(e *env, r *Row, c *Call) string {
			s, sep := c.arg(e, r, 0), c.arg(e, r, 1)
			i, ok := integer(c.arg(e, r, 2))
			if !ok || s == "" || sep == "" {
				return ""
			}
			parts := strings.Split(s, sep)
			if i < 0 {
				i += len(parts)
			}
			if i < 0 || i >= len(parts) {
				return ""
			}
			return own(s, parts[i])
		},
	},
	{
		name: "concat", sig: "concat(a, …)", doc: "nối các giá trị, bỏ giá trị thiếu; thiếu hết thì thiếu", min: 1, max: -1,
		eval: func(e *env, r *Row, c *Call) string {
			var b strings.Builder
			for i := 0; i < len(c.Args) && b.Len() <= maxText; i++ {
				b.WriteString(c.arg(e, r, i))
			}
			return e.limit(b.String())
		},
	},
	{
		name: "trim", sig: "trim(s)", doc: "bỏ khoảng trắng hai đầu", min: 1, max: 1,
		eval: func(e *env, r *Row, c *Call) string {
			v := c.arg(e, r, 0)
			return own(v, strings.TrimSpace(v))
		},
	},
	{
		name: "match", patternArg: 1, sig: `match(s, "mẫu")`, doc: "đúng khi s khớp mẫu RE2, không phân biệt A–Z, như =~", min: 2, max: 2, boolean: true,
		check: func(c *Call) (int, string) { return c.compilePattern(1) },
		eval: func(e *env, r *Row, c *Call) string {
			v := c.arg(e, r, 0)
			return boolean(v != "" && c.re.MatchString(lowerASCII(v)))
		},
	},
	{
		name: "regex_extract", patternArg: 1, sig: `regex_extract(s, "mẫu"[, nhóm])`, doc: "phần khớp nhóm đã chọn (mặc định nhóm 1, không có nhóm thì cả chỗ khớp); không khớp là thiếu", min: 2, max: 3,
		check: func(c *Call) (int, string) {
			if i, msg := c.compilePattern(1); msg != "" {
				return i, msg
			}
			c.group = min(1, c.re.NumSubexp())
			if len(c.Args) == 3 {
				g, ok := c.wholeNumber(2, 0, c.re.NumSubexp())
				if !ok {
					return 2, "the group must be a number of a group in the pattern"
				}
				c.group = g
			}
			return -1, ""
		},
		eval: func(e *env, r *Row, c *Call) string {
			v := c.arg(e, r, 0)
			// Khớp trên bản đã hạ A–Z rồi cắt từ chuỗi gốc: hạ chữ ASCII giữ nguyên vị trí byte.
			at := c.re.FindStringSubmatchIndex(lowerASCII(v))
			if v == "" || at == nil || at[2*c.group] < 0 {
				return ""
			}
			return own(v, v[at[2*c.group]:at[2*c.group+1]])
		},
	},
	{
		name: "regex_replace", patternArg: 1, sig: `regex_replace(s, "mẫu", "thay")`, doc: "thay mọi chỗ khớp; $1, ${tên} là nhóm đã khớp", min: 3, max: 3,
		check: func(c *Call) (int, string) {
			if i, msg := c.compilePattern(1); msg != "" {
				return i, msg
			}
			with, ok := c.constant(2)
			if !ok {
				return 2, "the replacement must be a constant string"
			}
			c.pieces = splitReplacement(with)
			return -1, ""
		},
		eval: func(e *env, r *Row, c *Call) string {
			v := c.arg(e, r, 0)
			var b strings.Builder
			var expanded []byte
			last := 0
			for _, at := range c.re.FindAllStringSubmatchIndex(lowerASCII(v), -1) {
				b.WriteString(v[last:at[0]])
				// Dừng ngay khi quá trần: bộ đệm không lớn hơn trần cộng một chỗ khớp và một mẫu thay.
				for i := 0; i < len(c.pieces) && b.Len() <= maxText; i++ {
					expanded = c.re.ExpandString(expanded[:0], c.pieces[i], v, at)
					b.Write(expanded)
				}
				if last = at[1]; b.Len() > maxText {
					break
				}
			}
			if b.Len() <= maxText {
				b.WriteString(v[last:])
			}
			return e.limit(b.String())
		},
	},
	{
		name: "cidr_match", sig: `cidr_match("10.0.0.0/8", ip)`, doc: "đúng khi địa chỉ nằm trong dải", min: 2, max: 2, boolean: true,
		check: func(c *Call) (int, string) {
			v, ok := c.constant(0)
			p, err := netip.ParsePrefix(v)
			if !ok || err != nil {
				return 0, "expected a CIDR range in quotes"
			}
			if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
				p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
			}
			c.prefix = p.Masked()
			return -1, ""
		},
		eval: func(e *env, r *Row, c *Call) string {
			a, err := netip.ParseAddr(c.arg(e, r, 1))
			return boolean(err == nil && c.prefix.Contains(a.Unmap()))
		},
	},
	{
		name: "is_private_ip", sig: "is_private_ip(ip)", doc: "đúng với địa chỉ nội bộ: RFC 1918, fc00::/7, loopback, link-local", min: 1, max: 1, boolean: true,
		eval: func(e *env, r *Row, c *Call) string {
			a, err := netip.ParseAddr(c.arg(e, r, 0))
			return boolean(err == nil && privateAddr(a.Unmap()))
		},
	},
	{
		name: "entropy", sig: "entropy(s)", doc: "độ hỗn loạn Shannon theo byte, bit mỗi byte", min: 1, max: 1,
		eval: func(e *env, r *Row, c *Call) string {
			v := c.arg(e, r, 0)
			if v == "" {
				return ""
			}
			var counts [256]int
			for i := range len(v) {
				counts[v[i]]++
			}
			h := 0.0
			for _, n := range counts {
				if n > 0 {
					p := float64(n) / float64(len(v))
					h -= p * math.Log2(p)
				}
			}
			return formatNumber(h)
		},
	},
	{
		name: "base64_decode", sig: "base64_decode(s)", doc: "giải base64, cả hai bảng chữ, có hay không đệm; hỏng là thiếu", min: 1, max: 1,
		eval: func(e *env, r *Row, c *Call) string {
			s := strings.TrimRight(c.arg(e, r, 0), "=")
			enc := base64.RawStdEncoding
			if strings.ContainsAny(s, "-_") {
				enc = base64.RawURLEncoding
			}
			out, err := enc.DecodeString(s)
			if err != nil {
				return ""
			}
			return e.limit(string(out))
		},
	},
	{
		name: "url_decode", sig: "url_decode(s)", doc: "giải %XX; dấu + giữ nguyên; hỏng là thiếu", min: 1, max: 1,
		eval: func(e *env, r *Row, c *Call) string {
			out, err := url.PathUnescape(c.arg(e, r, 0))
			if err != nil {
				return ""
			}
			return out
		},
	},
	{
		name: "root_domain", sig: "root_domain(s)", doc: "tên miền gốc theo Public Suffix List", min: 1, max: 1,
		eval: func(e *env, r *Row, c *Call) string {
			d := strings.TrimSuffix(lowerASCII(c.arg(e, r, 0)), ".")
			if _, err := netip.ParseAddr(d); err == nil {
				return "" // "3.4" của một địa chỉ không phải tên miền
			}
			out, err := publicsuffix.EffectiveTLDPlusOne(d)
			if err != nil {
				return ""
			}
			return out
		},
	},
	{
		name: "now", sig: "now()", doc: "giờ lúc đặt câu", min: 0, max: 0, clock: true,
		eval: func(e *env, _ *Row, _ *Call) string {
			if e.now.IsZero() {
				return ""
			}
			return e.now.UTC().Format(timeLayout)
		},
	},
	{
		name: "strftime", sig: "strftime(t, định_dạng)", doc: "viết giờ theo %Y %m %d %H %M %S %j %a %%, múi giờ của bản cài", min: 2, max: 2, clock: true,
		check: func(c *Call) (int, string) {
			f, ok := c.constant(1)
			if !ok {
				return 1, "the format must be a constant string"
			}
			for i := 0; i < len(f); i++ {
				if f[i] != '%' {
					continue
				}
				if i+1 >= len(f) || !strings.ContainsRune(strftimeDirectives, rune(f[i+1])) {
					return 1, "the format knows %Y %m %d %H %M %S %j %a and %%"
				}
				i++
			}
			return -1, ""
		},
		eval: func(e *env, r *Row, c *Call) string {
			t, ok := c.local(e, r, 0)
			if !ok {
				return ""
			}
			f, _ := c.constant(1)
			return e.limit(strftime(t, f))
		},
	},
	{
		name: "hour", sig: "hour(t)", doc: "giờ trong ngày, 0–23, múi giờ của bản cài", min: 1, max: 1, clock: true,
		eval: func(e *env, r *Row, c *Call) string {
			if t, ok := c.local(e, r, 0); ok {
				return strconv.Itoa(t.Hour())
			}
			return ""
		},
	},
	{
		name: "weekday", sig: "weekday(t)", doc: "thứ trong tuần: 1 là thứ Hai, 7 là Chủ nhật, múi giờ của bản cài", min: 1, max: 1, clock: true,
		eval: func(e *env, r *Row, c *Call) string {
			if t, ok := c.local(e, r, 0); ok {
				return strconv.Itoa((int(t.Weekday())+6)%7 + 1)
			}
			return ""
		},
	},
	{
		name: "date_diff", sig: `date_diff("đơn_vị", từ, đến)`, doc: "số second, minute, hour hay day trọn vẹn từ từ tới đến", min: 3, max: 3,
		check: func(c *Call) (int, string) {
			if u, ok := c.constant(0); !ok || dateUnits[u] == 0 {
				return 0, `the unit is "second", "minute", "hour" or "day"`
			}
			return -1, ""
		},
		eval: func(e *env, r *Row, c *Call) string {
			unit, _ := c.constant(0)
			from, ok1 := parseTime(c.arg(e, r, 1))
			to, ok2 := parseTime(c.arg(e, r, 2))
			if !ok1 || !ok2 {
				return ""
			}
			return strconv.FormatInt(int64(to.Sub(from)/dateUnits[unit]), 10)
		},
	},
	{
		name: "round", sig: "round(x[, n])", doc: "làm tròn tới n chữ số sau dấu phẩy (mặc định 0), nửa ra xa số 0", min: 1, max: 2,
		check: func(c *Call) (int, string) {
			if len(c.Args) == 2 {
				if _, ok := c.wholeNumber(1, 0, 15); !ok {
					return 1, "the number of decimals is a whole number from 0 to 15"
				}
			}
			return numbers(0)(c)
		},
		eval: func(e *env, r *Row, c *Call) string {
			v := c.arg(e, r, 0)
			if !isNumber(v) {
				return ""
			}
			n := 0
			if len(c.Args) == 2 {
				n, _ = c.wholeNumber(1, 0, 15)
			}
			p := math.Pow10(n)
			return formatNumber(math.Round(number(v)*p) / p)
		},
	},
	{
		name: "floor", sig: "floor(x)", doc: "số nguyên lớn nhất không quá x", min: 1, max: 1, check: numbers(0),
		eval: func(e *env, r *Row, c *Call) string {
			if v := c.arg(e, r, 0); isNumber(v) {
				return formatNumber(math.Floor(number(v)))
			}
			return ""
		},
	},
	{
		name: "abs", sig: "abs(x)", doc: "giá trị tuyệt đối", min: 1, max: 1, check: numbers(0),
		eval: func(e *env, r *Row, c *Call) string {
			if v := c.arg(e, r, 0); isNumber(v) {
				return formatNumber(math.Abs(number(v)))
			}
			return ""
		},
	},
}
