package query

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Tệp này là các phép so của LLD 08 mục 3.5 ngoài sáu phép "=", "!=", "<", "<=", ">", ">=": nút của
// cây, cách dựng từ chữ người dùng gõ, và cách tính trên một dòng. Dạng phủ định ("!=*", "!~", "!="
// với đại diện hay dải IP) là *Not quanh dạng khẳng định, nên mỗi phép chỉ có một nút và thiếu trường
// thì phủ định luôn đúng.
//
// Mọi thứ tốn công (biên dịch regex, dựng tập của IN, hạ chữ) làm một lần lúc biên dịch câu, vì phép
// so chạy trên tới một triệu dòng. Trường không xuất là kết quả dựng sẵn từ trường xuất; kho chỉ đọc
// trường xuất.

// Các trần riêng của phép so (LLD 08 mục 5, T-08). Một phép so chạy trên mọi dòng, nên một mẫu tốn
// gấp nghìn lần làm cả câu chiếm một chỗ chạy hàng giờ; ctx chỉ được hỏi giữa hai dòng.
const (
	maxPattern      = 1 << 10 // số byte của một mẫu regex hay đại diện
	maxRegexProgram = 2000    // cỡ ước lượng của chương trình regex đã biên dịch (số lệnh)
)

// Has đúng khi trường có giá trị: "f=*".
type Has struct{ Field Field }

// In đúng khi trường bằng một trong Values: "f IN (a, b)". Cùng nghĩa với "=" nối bằng OR, nhưng
// tính bằng tập nên một danh sách dài không chậm theo số phần tử.
type In struct {
	Field  Field
	Values []Value
	texts  map[string]struct{}  // giá trị không phải số, đã hạ A–Z
	nums   map[float64]struct{} // giá trị là số
}

// Like là ký tự đại diện: "*" là chuỗi bất kỳ, "?" là một ký tự (code point; byte hỏng tính một).
// Gập A–Z. Thiếu trường thì sai.
type Like struct {
	Field   Field
	Pattern string // như người viết câu gõ, chỉ có ở chữ không ngoặc
	re      *regexp.Regexp
	// shape và lit là đường tắt cho mẫu chỉ có "*" ở đầu hay cuối (xem likeShapeOf); likeRegexp thì chạy re.
	shape likeShape
	lit   string // phần chữ của mẫu, đã hạ A–Z
}

// CIDR đúng khi địa chỉ của trường nằm trong Prefix. Prefix đã cắt bit máy và đã gỡ IPv4-mapped, nên
// họ địa chỉ của nó là họ của địa chỉ được so: "::/0" không chứa địa chỉ IPv4 nào.
type CIDR struct {
	Field  Field
	Prefix netip.Prefix
}

// Regex là "=~": RE2, không neo, gập A–Z. Thiếu trường thì sai, kể cả khi mẫu khớp chuỗi rỗng.
type Regex struct {
	Field   Field
	Pattern string // mẫu người viết câu gõ
	// Folded là Pattern đã đổi để khớp trên chuỗi đã hạ A–Z (foldASCII). Kho đẩy xuống ClickHouse đúng
	// mẫu này trên lower(cột), nên hai đường khớp cùng một mẫu (LLD 08 mục 3.8).
	Folded string
	re     *regexp.Regexp
}

// SubstrOp là phép so một phần chữ.
type SubstrOp uint8

// Ba phép so một phần chữ.
const (
	OpContains SubstrOp = iota + 1
	OpStartsWith
	OpEndsWith
)

var substrText = [...]string{OpContains: "CONTAINS", OpStartsWith: "STARTSWITH", OpEndsWith: "ENDSWITH"}

// String trả từ khoá của phép so như người viết câu gõ.
func (o SubstrOp) String() string {
	if o == 0 || int(o) >= len(substrText) {
		return "?"
	}
	return substrText[o]
}

// Substr là "f CONTAINS v", "f STARTSWITH v", "f ENDSWITH v": so một phần chữ, gập A–Z. Thiếu thì sai.
type Substr struct {
	Field  Field
	Op     SubstrOp
	Text   string
	folded string
}

// Text là một từ hay một cụm đứng một mình: tìm trong log gốc, gập A–Z, nguyên từ (containsWord).
type Text struct {
	Phrase string
	folded string
}

// IOC là "ioc=v": v ở bất kỳ trường cùng loại nào. Địa chỉ IP thì so IP nguồn, IP đích; còn lại so tên
// miền của câu DNS, hay tìm v thành nguyên từ trong log gốc (tên miền, mã băm).
type IOC struct {
	Value  string // IP đã viết theo netip; còn lại giữ nguyên
	addr   bool   // Value là địa chỉ IP
	folded string
}

// expr đánh dấu *Has là một Expr; không làm gì.
func (*Has) expr() {}

// expr đánh dấu *In là một Expr; không làm gì.
func (*In) expr() {}

// expr đánh dấu *Like là một Expr; không làm gì.
func (*Like) expr() {}

// expr đánh dấu *CIDR là một Expr; không làm gì.
func (*CIDR) expr() {}

// expr đánh dấu *Regex là một Expr; không làm gì.
func (*Regex) expr() {}

// expr đánh dấu *Substr là một Expr; không làm gì.
func (*Substr) expr() {}

// expr đánh dấu *Text là một Expr; không làm gì.
func (*Text) expr() {}

// expr đánh dấu *IOC là một Expr; không làm gì.
func (*IOC) expr() {}

// IsIP báo v của ioc là một địa chỉ IP; kho dùng nó để biết cần cột nào.
func (n *IOC) IsIP() bool { return n.addr }

// newIn dựng nút IN cùng tập tra của nó từ các hằng đã kiểm.
func newIn(f Field, values []Value) *In {
	n := &In{Field: f, Values: values, texts: map[string]struct{}{}, nums: map[float64]struct{}{}}
	for _, v := range values {
		if v.IsNumber {
			n.nums[v.Number] = struct{}{}
		} else {
			n.texts[lowerASCII(v.Text)] = struct{}{}
		}
	}
	return n
}

// has báo giá trị v (khác rỗng hay rỗng) bằng một phần tử, theo đúng nghĩa của "=" (equal): số so theo
// giá trị, còn lại so chữ gập A–Z. Chữ của một hằng không phải số không bao giờ bằng một số, vì gập
// chỉ đổi chữ cái.
func (n *In) has(v string) bool {
	if isNumber(v) {
		if _, ok := n.nums[number(v)]; ok {
			return true
		}
	}
	_, ok := n.texts[lowerASCII(v)]
	return ok
}

// newLike đổi mẫu đại diện thành regex neo hai đầu trên chuỗi đã hạ A–Z. Dùng RE2 để thời gian luôn
// tuyến tính, thay vì tự viết bộ khớp lùi có thể mất bình phương. Mẫu đến từ một chữ trần nên là
// UTF-8 đúng.
func newLike(f Field, pattern string) (*Like, error) {
	var b strings.Builder
	b.WriteString(`\A`)
	for _, r := range pattern {
		switch r {
		case '*':
			b.WriteString(`(?s:.*)`)
		case '?':
			b.WriteString(`(?s:.)`)
		default:
			b.WriteString(regexp.QuoteMeta(lowerASCII(string(r))))
		}
	}
	b.WriteString(`\z`)
	re, err := regexp.Compile(b.String())
	if err != nil {
		return nil, fmt.Errorf("compile wildcard: %w", err)
	}
	shape, lit := likeShapeOf(pattern)
	return &Like{Field: f, Pattern: pattern, re: re, shape: shape, lit: lit}, nil
}

// likeShape là dạng của một mẫu đại diện.
type likeShape uint8

// Các dạng so được bằng hàm chuỗi; mẫu khác là likeRegexp.
const (
	likeRegexp   likeShape = iota
	likePrefix             // abc*
	likeSuffix             // *abc
	likeContains           // *abc*
)

// likeShapeOf nhận ra mẫu chỉ có "*" ở đầu, ở cuối hay cả hai, là gần hết các mẫu của luật ("*.exe", "*-enc*"). So
// chúng bằng HasPrefix, HasSuffix, Contains nhanh hơn regex hàng chục lần, mà matcher thử mỗi sự kiện qua hàng nghìn
// luật. Kết quả phải giống hệt regex (TestLike_ShortcutSameAsRegexp): mẫu có "?", có "*" ở giữa, hay có U+FFFD (regex
// đọc byte hỏng thành ký tự đó) thì vẫn đi regex.
func likeShapeOf(pattern string) (likeShape, string) {
	lit := strings.Trim(pattern, "*")
	if strings.ContainsAny(lit, "*?") || strings.ContainsRune(lit, utf8.RuneError) || !utf8.ValidString(lit) {
		return likeRegexp, ""
	}
	head, tail := strings.HasPrefix(pattern, "*"), strings.HasSuffix(pattern, "*")
	switch {
	case head && tail:
		return likeContains, lowerASCII(lit)
	case head:
		return likeSuffix, lowerASCII(lit)
	case tail:
		return likePrefix, lowerASCII(lit)
	}
	return likeRegexp, "" // không có đại diện nào: để regex so trọn chuỗi
}

// matches báo giá trị v, đã hạ A–Z, khớp mẫu. Người gọi đã loại v rỗng.
func (l *Like) matches(v string) bool {
	switch l.shape {
	case likePrefix:
		return strings.HasPrefix(v, l.lit)
	case likeSuffix:
		return strings.HasSuffix(v, l.lit)
	case likeContains:
		return strings.Contains(v, l.lit)
	case likeRegexp:
	}
	return l.re.MatchString(v)
}

// errTooLarge là mẫu regex mà chương trình đã biên dịch quá cỡ.
var errTooLarge = errors.New("the regular expression is too large")

// newRegex kiểm mẫu, đổi nó để khớp trên chuỗi đã hạ A–Z, và biên dịch. Cỡ được ước lượng trên cây
// TRƯỚC khi biên dịch: "(x){1000}" lặp vài lần thành hàng trăm nghìn lệnh, và biên dịch chúng đã
// tốn hàng trăm MB trước khi đếm được. Lỗi là *syntax.Error của thư viện chuẩn hay errTooLarge.
func newRegex(f Field, pattern string) (*Regex, error) {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil, err
	}
	if programSize(re) > maxRegexProgram {
		return nil, errTooLarge
	}
	folded := foldASCII(re).String()
	compiled, err := regexp.Compile(folded)
	if err != nil {
		return nil, err
	}
	return &Regex{Field: f, Pattern: pattern, Folded: folded, re: compiled}, nil
}

// programSize ước lượng số lệnh của chương trình mà cây re biên dịch ra, chặn ở quá maxRegexProgram để
// phép nhân không tràn. Lặp {m,n} chép cây con n lần (hay m lần khi không có n).
func programSize(re *syntax.Regexp) int {
	if re.Op == syntax.OpLiteral {
		return min(len(re.Rune), maxRegexProgram+1)
	}
	if re.Op == syntax.OpRepeat {
		return min(max(re.Min, re.Max, 1)*(programSize(re.Sub[0])+1), maxRegexProgram+1)
	}
	size := 1
	for _, s := range re.Sub {
		size += programSize(s)
	}
	return min(size, maxRegexProgram+1)
}

// foldASCII trả bản của re khớp trên chuỗi đã hạ A–Z đúng như re khớp "không phân biệt A–Z" trên chuỗi
// gốc: chữ hoa trong chữ thường thành chữ thường; lớp thường thêm chữ thường của mọi chữ hoa nó có;
// lớp phủ định ([^…], \W, \S: nhận ra ở chỗ có unicode.MaxRune) giữ một chữ thường chỉ khi chữ hoa của
// nó cũng trong lớp. Ví dụ [^A] không được khớp "a". Chữ ngoài ASCII không đổi, đúng quy tắc gập của
// "=". Không sửa re: trả nút mới, vì cây của syntax có thể dùng chung bảng rune của lớp Perl.
func foldASCII(re *syntax.Regexp) *syntax.Regexp {
	out := *re
	// Chỉ chữ thường và lớp ký tự mang chữ cái; mọi loại nút khác chỉ cần đổi cây con.
	if re.Op == syntax.OpLiteral {
		out.Rune = slices.Clone(re.Rune)
		for i, r := range out.Rune {
			if 'A' <= r && r <= 'Z' {
				out.Rune[i] = r + 'a' - 'A'
			}
		}
	}
	if re.Op == syntax.OpCharClass {
		out.Rune = foldClass(re.Rune)
	}
	if len(re.Sub) > 0 {
		out.Sub = make([]*syntax.Regexp, len(re.Sub))
		for i, s := range re.Sub {
			out.Sub[i] = foldASCII(s)
		}
	}
	return &out
}

// foldClass làm phần lớp ký tự của foldASCII. pairs là các khoảng [lo, hi] xếp tăng và rời nhau, đúng
// dạng syntax.Regexp.Rune; kết quả cũng vậy, vì String() dựa vào thứ tự đó để in lớp phủ định.
func foldClass(pairs []rune) []rune {
	in := func(c rune) bool {
		for i := 0; i+1 < len(pairs); i += 2 {
			if pairs[i] <= c && c <= pairs[i+1] {
				return true
			}
		}
		return false
	}
	negated := len(pairs) > 0 && pairs[len(pairs)-1] == unicode.MaxRune
	var out [][2]rune
	for i := 0; i+1 < len(pairs); i += 2 {
		out = append(out, [2]rune{pairs[i], pairs[i+1]})
	}
	if negated {
		for c := 'a'; c <= 'z'; c++ {
			if !in(c-'a'+'A') && in(c) {
				out = removeRune(out, c)
			}
		}
	} else {
		for c := 'A'; c <= 'Z'; c++ {
			if in(c) && !in(c+'a'-'A') {
				out = append(out, [2]rune{c + 'a' - 'A', c + 'a' - 'A'})
			}
		}
	}
	slices.SortFunc(out, func(a, b [2]rune) int { return int(a[0] - b[0]) })
	flat := make([]rune, 0, 2*len(out))
	for _, r := range out {
		if n := len(flat); n > 0 && r[0] <= flat[n-1]+1 {
			flat[n-1] = max(flat[n-1], r[1])
			continue
		}
		flat = append(flat, r[0], r[1])
	}
	return flat
}

// removeRune bỏ c khỏi danh sách khoảng, cắt khoảng chứa nó làm hai.
func removeRune(ranges [][2]rune, c rune) [][2]rune {
	var out [][2]rune
	for _, r := range ranges {
		if c < r[0] || c > r[1] {
			out = append(out, r)
			continue
		}
		if r[0] < c {
			out = append(out, [2]rune{r[0], c - 1})
		}
		if c < r[1] {
			out = append(out, [2]rune{c + 1, r[1]})
		}
	}
	return out
}

// newSubstr dựng nút CONTAINS, STARTSWITH hay ENDSWITH.
func newSubstr(f Field, op SubstrOp, text string) *Substr {
	return &Substr{Field: f, Op: op, Text: text, folded: lowerASCII(text)}
}

// newText dựng nút tìm từ trong log gốc.
func newText(phrase string) *Text { return &Text{Phrase: phrase, folded: lowerASCII(phrase)} }

// newIOC dựng nút ioc. v đã được kiểm không phải dải IP.
func newIOC(v string) *IOC {
	if a, err := netip.ParseAddr(v); err == nil && a.Zone() == "" && a != netip.IPv6Unspecified() {
		return &IOC{Value: a.Unmap().String(), addr: true}
	}
	return &IOC{Value: v, folded: lowerASCII(v)}
}

// lowerASCII hạ A–Z, giữ mọi byte khác. Không cấp phát khi s không có chữ hoa ASCII, là trường hợp
// thường gặp trên đường nóng. Không dùng strings.ToLower vì nó gập cả chữ ngoài ASCII (ADR-0017).
func lowerASCII(s string) string {
	i := 0
	for i < len(s) && (s[i] < 'A' || s[i] > 'Z') {
		i++
	}
	if i == len(s) {
		return s
	}
	b := []byte(s)
	for ; i < len(b); i++ {
		b[i] = lowerByte(b[i])
	}
	return string(b)
}

// isSeparator báo byte tách từ: ASCII không phải chữ hay số. Byte ngoài ASCII là một phần của từ, đúng
// như bộ tách splitByNonAlpha mà chỉ mục chữ của ClickHouse dùng, nên "ng" không khớp bên trong "đặng".
func isSeparator(c byte) bool {
	if c >= utf8.RuneSelf {
		return false
	}
	alnum := 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9'
	return !alnum
}

// Words tách s thành các từ đúng theo ranh giới mà phép tìm trong log gốc dùng. Kho dùng nó để đòi chỉ mục chữ từng từ
// của một cụm.
func Words(s string) []string {
	var out []string
	start := -1
	for i := 0; i <= len(s); i++ {
		switch {
		case i < len(s) && !isSeparator(s[i]):
			if start < 0 {
				start = i
			}
		case start >= 0:
			out = append(out, s[start:i])
			start = -1
		}
	}
	return out
}

// containsWord báo phrase đứng trong s thành nguyên từ: ngay trước và ngay sau nó là đầu, cuối chuỗi
// hay một byte tách từ. Hai chuỗi đã hạ A–Z. Khi một chỗ khớp không đúng ranh giới, chỗ khớp đúng kế
// tiếp chỉ có thể bắt đầu ngay sau một byte tách từ, nên nhảy tới đó thay vì lùi từng byte; chuỗi lặp
// do kẻ tấn công gửi không làm thời gian tăng theo bình phương.
func containsWord(s, phrase string) bool {
	edge := func(i int) bool { return i < 0 || i >= len(s) || isSeparator(s[i]) }
	for from := 0; from <= len(s); {
		i := strings.Index(s[from:], phrase)
		if i < 0 {
			return false
		}
		start := from + i
		if edge(start-1) && edge(start+len(phrase)) {
			return true
		}
		j := start
		for j < len(s) && !isSeparator(s[j]) {
			j++
		}
		from = j + 1
	}
	return false
}
