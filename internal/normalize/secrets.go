package normalize

import (
	"bytes"
	"slices"
	"strings"

	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
)

// Che bí mật trước khi dòng log vào kho (T-39, ADR-0032, LLD 11 mục 3.6). Che theo mẫu, không phải che hết: bí mật viết
// dạng lạ hay đã mã hoá thì lọt, và chỗ nào nói với người vận hành về việc này đều phải nói vậy. Viết tay thay cho regex:
// đây là đường nóng và regex không phân biệt hoa thường chậm hơn cả parser.

// masked là chữ đứng thay một giá trị bí mật.
const masked = "***"

// secretSuffixes là đuôi của tên khoá mang bí mật, chữ thường. So theo đuôi nên "db_password", "clientSecret" và
// "x-api-key" đều khớp.
var secretSuffixes = []string{
	"password", "passwd", "pwd", "passphrase", "secret", "token", "apikey", "api_key", "api-key",
	"private_key", "secret_key", "access_key", "authorization",
}

// authSchemes là chữ đứng trước phần bí mật trong header Authorization; nó được giữ lại.
var authSchemes = []string{"bearer", "basic", "token", "apikey", "digest"}

// minBearer là độ dài nhỏ nhất của chữ sau "Bearer" đứng một mình để coi là token, để câu như "bearer of bad news"
// không bị che.
const minBearer = 16

// secretKey báo name là tên khoá mang bí mật.
func secretKey(name string) bool {
	lower := strings.ToLower(name)
	return slices.ContainsFunc(secretSuffixes, func(s string) bool { return strings.HasSuffix(lower, s) })
}

// maskRecord che bí mật trong dòng gốc và trong thuộc tính của vỏ (HEC, OTLP) của env, sửa tại chỗ, và báo có che gì
// không. env phải là bản riêng của người gọi.
func maskRecord(env *ingestv1.RawRecord) bool {
	payload, changed := maskPayload(env.GetPayload())
	if changed {
		env.Payload = payload
	}
	for name, value := range env.GetAttributes() {
		// Thuộc tính có sẵn cặp khoá và giá trị, nên khoá bí mật thì che cả giá trị.
		if secretKey(name) {
			if worthMasking(value) {
				env.Attributes[name], changed = masked, true
			}
			continue
		}
		if out, ok := maskSecrets([]byte(value)); ok {
			env.Attributes[name], changed = string(out), true
		}
	}
	return changed
}

// maskPayload che dòng gốc. Sự kiện XML (của Windows) được che theo từng đoạn chữ giữa hai thẻ, các dòng khác che cả
// dòng như thường.
func maskPayload(line []byte) ([]byte, bool) {
	head := bytes.TrimLeft(line, " \t\r\n\ufeff")
	if bytes.HasPrefix(head, []byte("<Event")) || bytes.HasPrefix(head, []byte("<?xml")) {
		return maskXML(line)
	}
	return maskSecrets(line)
}

// Năm thực thể có sẵn của XML, để giải trước khi che và viết lại sau khi che.
var (
	xmlDecoder = strings.NewReplacer("&lt;", "<", "&gt;", ">", "&quot;", `"`, "&apos;", "'", "&amp;", "&")
	xmlEncoder = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
)

// registryPasswords là đuôi (chữ thường) của các giá trị registry mà chính Windows giữ mật khẩu ở dạng đọc được: tự đăng
// nhập của Winlogon. Danh sách đích danh chứ không xét theo đuôi "password": giấu mọi giá trị có tên như vậy thì kẻ tấn
// công đặt tên giá trị ở khoá Run là "password" để giấu đường dẫn mã độc khỏi luật.
var registryPasswords = []string{`\winlogon\defaultpassword`, `\winlogon\altdefaultpassword`}

// registryPassword báo đoạn chữ target (TargetObject của Sysmon) là một giá trị registry giữ mật khẩu.
func registryPassword(target []byte) bool {
	lower := strings.ToLower(string(bytes.TrimSpace(target)))
	return slices.ContainsFunc(registryPasswords, func(s string) bool { return strings.HasSuffix(lower, s) })
}

// maskXML che từng đoạn chữ giữa hai thẻ, nên một chỗ che không bao giờ ăn qua thẻ: che cả dòng thì "password=\"" không
// đóng nháy trong một dòng lệnh nuốt mọi thứ tới hết dòng, XML hỏng, và người chạy lệnh giấu được tiến trình của mình
// khỏi mọi luật. Đoạn có thực thể được giải rồi mới che, vì Windows viết dấu nháy thành &quot;; chỉ đoạn nào bị che mới
// được viết lại. Phần tử <Data Name='…'> có tên là khoá bí mật thì che cả giá trị. Sự kiện đặt giá trị registry (Sysmon
// 13) viết mật khẩu ở Details mà tên khoá lại nằm ở TargetObject đứng trước, nên Details của nó được che theo đó.
func maskXML(line []byte) ([]byte, bool) {
	var out []byte
	last := 0 // byte đầu tiên của line chưa chép sang out
	secret := false
	data := ""        // thuộc tính Name của <Data> đang mở
	password := false // TargetObject vừa đọc giữ mật khẩu, nên Details của sự kiện này là mật khẩu
	for from := 0; from < len(line); {
		lt := bytes.IndexByte(line[from:], '<')
		if lt < 0 {
			lt = len(line) - from
		}
		if text := line[from : from+lt]; len(text) > 0 {
			switch data {
			case "TargetObject":
				password = registryPassword(text)
			case "Details":
				secret = secret || password
			}
			if with, ok := maskText(text, secret); ok {
				out = append(append(out, line[last:from]...), with...)
				last = from + lt
			}
		}
		from += lt
		gt := bytes.IndexByte(line[from:], '>')
		if gt < 0 {
			if with, ok := maskText(line[from:], false); ok {
				out = append(append(out, line[last:from]...), with...)
				last = len(line)
			}
			break
		}
		tag := line[from : from+gt+1]
		secret, data = secretElement(tag), dataName(tag)
		from += gt + 1
	}
	if out == nil {
		return line, false
	}
	return append(out, line[last:]...), true
}

// maskText che một đoạn chữ của XML. secret nghĩa là cả đoạn là giá trị của một khoá bí mật.
func maskText(text []byte, secret bool) ([]byte, bool) {
	if secret {
		if !worthMasking(strings.TrimSpace(string(text))) {
			return nil, false
		}
		return []byte(masked), true
	}
	if bytes.IndexByte(text, '&') < 0 {
		out, ok := maskSecrets(text)
		return out, ok
	}
	out, ok := maskSecrets([]byte(xmlDecoder.Replace(string(text))))
	if !ok {
		return nil, false
	}
	return []byte(xmlEncoder.Replace(string(out))), true
}

// secretElement báo thẻ mở tag đứng trước giá trị của một khoá bí mật: thuộc tính Name của Data, hay chính tên thẻ.
func secretElement(tag []byte) bool {
	if len(tag) < 2 || tag[1] == '/' || bytes.HasSuffix(tag, []byte("/>")) {
		return false
	}
	name := string(bytes.TrimRight(tag[1:len(tag)-1], " \t\r\n"))
	element, attributes, _ := strings.Cut(name, " ")
	if element != "Data" {
		return secretKey(element)
	}
	return secretKey(nameAttribute(attributes))
}

// dataName trả thuộc tính Name của thẻ mở <Data …>, rỗng với mọi thẻ khác.
func dataName(tag []byte) string {
	rest, ok := bytes.CutPrefix(tag, []byte("<Data "))
	if !ok || bytes.HasSuffix(rest, []byte("/>")) {
		return ""
	}
	return nameAttribute(string(rest[:len(rest)-1]))
}

// nameAttribute trả giá trị của Name='…' trong phần thuộc tính của một thẻ, rỗng khi không có hay nháy không đóng.
func nameAttribute(attributes string) string {
	_, value, ok := strings.Cut(attributes, "Name=")
	if !ok || len(value) < 2 {
		return ""
	}
	end := strings.IndexByte(value[1:], value[0])
	if end < 0 {
		return ""
	}
	return value[1 : 1+end]
}

// edit là một đoạn [from, to) của dòng được thay bằng with.
type edit struct {
	from, to int
	with     string
}

// maskSecrets trả line với giá trị của mật khẩu, token và khoá thay bằng "***", và báo có che gì không. Không có gì để
// che thì trả chính line, không cấp phát; ngược lại trả slice mới, line không bị sửa. Chỉ thay phần giá trị, nên JSON và
// khoá=giá trị vẫn đọc được. Chạy lại trên kết quả không đổi gì thêm. Thuần, dùng được từ nhiều goroutine.
func maskSecrets(line []byte) ([]byte, bool) {
	var edits []edit
	done := 0 // byte đầu tiên chưa nằm trong đoạn đã che
	add := func(e edit, ok bool) {
		if ok && e.from >= done {
			edits, done = append(edits, e), e.to
		}
	}
	for i := range line {
		// Bỏ qua phần đã che. Không có dòng này thì "password=password=…" quét tới hết dòng ở mỗi dấu "=": đo được 31
		// giây cho một dòng 256 KiB (T-09). Đường bị từ chối cũng không được quét dài qua chỗ còn dấu phân cách.
		if i < done {
			continue
		}
		switch line[i] {
		case '=':
			add(afterSeparator(line, i))
		case ':':
			if i+2 < len(line) && line[i+1] == '/' && line[i+2] == '/' {
				add(userInfo(line, i+3))
				continue
			}
			add(afterSeparator(line, i))
		case '-':
			add(afterFlag(line, i))
		case 'b', 'B':
			add(afterBearer(line, i))
		}
	}
	if len(edits) == 0 {
		return line, false
	}
	out := make([]byte, 0, len(line))
	last := 0
	for _, e := range edits {
		out = append(append(out, line[last:e.from]...), e.with...)
		last = e.to
	}
	return append(out, line[last:]...), true
}

// isKeyByte báo b có thể nằm trong tên khoá.
func isKeyByte(b byte) bool {
	return b == '_' || b == '-' || b == '.' || (b|0x20 >= 'a' && b|0x20 <= 'z') || (b >= '0' && b <= '9')
}

// isSpace báo b là dấu cách hay tab.
func isSpace(b byte) bool { return b == ' ' || b == '\t' }

// keyBefore đọc ngược từ dấu phân cách ở sep để lấy tên khoá, bỏ qua dấu cách và dấu nháy đóng. quote là dấu nháy bao
// khoá: "", `"`, "'" hay `\"` (JSON nằm trong chuỗi JSON).
func keyBefore(line []byte, sep int) (start, end int, quote string) {
	end = sep
	for end > 0 && isSpace(line[end-1]) {
		end--
	}
	if end > 0 && (line[end-1] == '"' || line[end-1] == '\'') {
		quote = string(line[end-1])
		end--
		if quote == `"` && end > 0 && line[end-1] == '\\' {
			quote = `\"`
			end--
		}
	}
	start = end
	for start > 0 && isKeyByte(line[start-1]) {
		start--
	}
	return start, end, quote
}

// afterSeparator trả đoạn cần che khi ký tự ở sep ("=" hay ":") đứng sau một khoá bí mật.
func afterSeparator(line []byte, sep int) (edit, bool) {
	start, end, keyQuote := keyBefore(line, sep)
	if start == end || !secretKey(string(line[start:end])) {
		return edit{}, false
	}
	key := string(line[start:end])
	colon := line[sep] == ':'
	v := sep + 1
	// "password= user=an" là giá trị rỗng, không phải "user=an". Chỉ nhảy qua dấu cách sau "=" khi trước nó cũng có.
	spaced := colon || (sep > 0 && isSpace(line[sep-1]))
	switch {
	case colon && v < len(line) && line[v] == ':': // "::" của IPv6 hay của C++
		return edit{}, false
	case !colon && v < len(line) && line[v] == '=': // phép so "=="
		return edit{}, false
	case !colon && v < len(line) && line[v] == '>': // "password => x"
		v, spaced = v+1, true
	// "passwd: …" là tên chương trình trong syslog, không phải khoá.
	case colon && keyQuote == "" && key == "passwd":
		return edit{}, false
	// PAM viết "(dịch-vụ:loại)", như "pam_unix(password:auth)".
	case colon && start > 0 && line[start-1] == '(' && v < len(line) && !isSpace(line[v]):
		return edit{}, false
	}
	for spaced && v < len(line) && isSpace(line[v]) {
		v++
	}
	if v >= len(line) || isSpace(line[v]) {
		return edit{}, false
	}

	switch {
	case bytes.HasPrefix(line[v:], []byte(`\"`)):
		return quoted(line, v+2, `\"`)
	case line[v] == '"' || line[v] == '\'':
		return quoted(line, v+1, string(line[v]))
	case line[v] == '{' || line[v] == '[': // đối tượng: khoá bên trong tự được xét
		return edit{}, false
	}
	// "PWD=/home/an" của sudo là thư mục đang đứng, không phải mật khẩu. Xét trước khi tìm chỗ hết chữ, để một dòng đầy
	// "PWD=/" không bị quét đi quét lại.
	if key == "PWD" && line[v] == '/' {
		return edit{}, false
	}
	to := wordEnd(line, v)
	if strings.EqualFold(key, "authorization") || strings.HasSuffix(strings.ToLower(key), "-authorization") {
		if slices.ContainsFunc(authSchemes, func(s string) bool { return bytes.EqualFold(line[v:to], []byte(s)) }) {
			for v = to; v < len(line) && isSpace(line[v]); {
				v++
			}
			to = wordEnd(line, v)
		}
	}
	value := string(line[v:to])
	if !worthMasking(value) {
		return edit{}, false
	}
	with := masked
	if colon && keyQuote != "" { // giá trị JSON không có nháy (số): thêm nháy để còn là JSON
		q := `"`
		if keyQuote == `\"` {
			q = `\"`
		}
		with = q + masked + q
	}
	return edit{v, to, with}, true
}

// quoted trả đoạn nằm giữa from và dấu nháy đóng quote. Thiếu nháy đóng thì che tới hết dòng.
func quoted(line []byte, from int, quote string) (edit, bool) {
	// Ngay sau dấu nháy mà là dấu đóng của JSON thì nháy đó kết thúc một chuỗi ("password="}), không mở giá trị nào.
	next := from
	for next < len(line) && isSpace(line[next]) {
		next++
	}
	if next >= len(line) || strings.IndexByte(",}]:", line[next]) >= 0 {
		return edit{}, false
	}
	to := from
	for to < len(line) {
		if bytes.HasPrefix(line[to:], []byte(quote)) {
			break
		}
		if quote != `\"` && line[to] == '\\' && to+1 < len(line) {
			to++
		}
		to++
	}
	if !worthMasking(string(line[from:to])) {
		return edit{}, false
	}
	return edit{from, to, masked}, true
}

// wordEnd trả chỗ kết thúc của một giá trị không có nháy bắt đầu ở from. Dấu đóng ngoặc ở cuối không tính.
func wordEnd(line []byte, from int) int {
	to := from
	for to < len(line) && strings.IndexByte(" \t\r\n\"'\\&;,<>|", line[to]) < 0 {
		to++
	}
	for to > from && strings.IndexByte(")]}", line[to-1]) >= 0 {
		to--
	}
	return to
}

// worthMasking báo value là thứ có thể là bí mật: không rỗng, không phải chữ "không có gì" và chưa bị che.
func worthMasking(value string) bool {
	switch value {
	case "", "-", "null", "nil", "(null)", "<nil>", "none", "true", "false":
		return false
	}
	return strings.Trim(value, "*") != ""
}

// afterFlag che giá trị viết sau một cờ dòng lệnh bằng dấu cách, như "--password s3cret".
func afterFlag(line []byte, i int) (edit, bool) {
	if i+2 >= len(line) || line[i+1] != '-' || (i > 0 && isKeyByte(line[i-1])) {
		return edit{}, false
	}
	end := i + 2
	for end < len(line) && isKeyByte(line[end]) {
		end++
	}
	if end >= len(line) || !isSpace(line[end]) || !secretKey(string(line[i+2:end])) {
		return edit{}, false
	}
	v := end
	for v < len(line) && isSpace(line[v]) {
		v++
	}
	if v >= len(line) || line[v] == '-' {
		return edit{}, false
	}
	if line[v] == '"' || line[v] == '\'' {
		return quoted(line, v+1, string(line[v]))
	}
	to := wordEnd(line, v)
	if !worthMasking(string(line[v:to])) {
		return edit{}, false
	}
	return edit{v, to, masked}, true
}

// afterBearer che token sau chữ "Bearer" đứng một mình, ngoài header Authorization.
func afterBearer(line []byte, i int) (edit, bool) {
	const word = "bearer "
	if i+len(word) > len(line) || !bytes.EqualFold(line[i:i+len(word)], []byte(word)) || (i > 0 && isKeyByte(line[i-1])) {
		return edit{}, false
	}
	v := i + len(word)
	to := v
	for to < len(line) && (isKeyByte(line[to]) || strings.IndexByte("~+/=", line[to]) >= 0) {
		to++
	}
	if to-v < minBearer {
		return edit{}, false
	}
	return edit{v, to, masked}, true
}

// userInfo che mật khẩu trong "lược-đồ://người:mật-khẩu@máy"; from là byte ngay sau "//".
func userInfo(line []byte, from int) (edit, bool) {
	end := from
	for end < len(line) && strings.IndexByte(" \t\r\n\"'\\/?#<>", line[end]) < 0 {
		end++
	}
	at := bytes.LastIndexByte(line[from:end], '@')
	if at < 0 {
		return edit{}, false
	}
	colon := bytes.IndexByte(line[from:from+at], ':')
	if colon < 0 || !worthMasking(string(line[from+colon+1:from+at])) {
		return edit{}, false
	}
	return edit{from + colon + 1, from + at, masked}, true
}
