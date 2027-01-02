package ingest

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/ingest/envelope"
	"github.com/duongbui234/siem-go/internal/ingest/identity"
	"github.com/duongbui234/siem-go/internal/ingest/publish"
)

// Đường của Splunk HTTP Event Collector (LLD 10 mục 3.9). Mọi đường dưới hecRoot là của HEC, kể cả đường lạ, để bên
// gửi HEC nhận 404 đúng hình dạng nó hiểu.
const (
	hecRoot    = "/services/collector"
	hecEvent   = hecRoot + "/event"
	hecRaw     = hecRoot + "/raw"
	hecAck     = hecRoot + "/ack"
	hecHealth  = hecRoot + "/health"
	hecVersion = "/1.0"
)

// hecProtocol là cửa nói như Splunk HEC: token "Splunk …" hay mật khẩu Basic, sự kiện là các đối tượng JSON, trả lời
// {"text","code"} theo bảng mã của Splunk. Không làm ack: 200 của siem-go đã là bền (ADR-0029). Không có trạng thái.
type hecProtocol struct{}

// name thoả protocol.
func (hecProtocol) name() string { return "hec" }

// channel thoả protocol.
func (hecProtocol) channel() ingestv1.Channel { return ingestv1.Channel_CHANNEL_SPLUNK_HEC }

// token thoả protocol: đúng một header Authorization, "Splunk <token>" hay Basic với mật khẩu là token. Token không
// bao giờ lấy từ địa chỉ, vì địa chỉ nằm trong log của proxy. Token không có đầu "sgo_" vẫn được tra: nó là "token lạ"
// (403 code 4) như Splunk trả, không phải header hỏng.
func (hecProtocol) token(r *http.Request) ([32]byte, *refusal) {
	values := r.Header.Values("Authorization")
	switch len(values) {
	case 0:
		return [32]byte{}, refuse(kindNoToken)
	case 1:
	default:
		return [32]byte{}, refuse(kindBadAuth)
	}
	scheme, token, _ := strings.Cut(values[0], " ")
	switch {
	case strings.EqualFold(scheme, "Splunk"):
	case strings.EqualFold(scheme, "Basic"):
		_, password, ok := r.BasicAuth()
		if !ok {
			return [32]byte{}, refuse(kindBadAuth)
		}
		token = password
	default:
		return [32]byte{}, refuse(kindBadAuth)
	}
	if token = strings.TrimSpace(token); token == "" {
		return [32]byte{}, refuse(kindBadAuth)
	}
	return identity.TokenSum(token), nil
}

// isHealthCheck thoả healthProtocol: hỏi sức khoẻ bằng GET hay HEAD không cần token, vì bộ cân bằng tải không có
// token. Phương thức khác đi đường thường, nên không token thì 401 như mọi đường.
func (hecProtocol) isHealthCheck(r *http.Request) bool {
	return (r.Method == http.MethodGet || r.Method == http.MethodHead) && hecPath(r.URL.Path) == hecHealth
}

// hecPath bỏ đuôi "/1.0" của một đường HEC: hai dạng làm cùng một việc.
func hecPath(path string) string { return strings.TrimSuffix(path, hecVersion) }

// check thoả protocol.
func (hecProtocol) check(r *http.Request) *refusal {
	switch hecPath(r.URL.Path) {
	case hecRoot, hecEvent, hecRaw:
		if r.URL.Path == hecRoot+hecVersion {
			return refuse(kindNotFound)
		}
		if r.Method != http.MethodPost {
			return refuse(kindMethodNotAllowed)
		}
		return nil
	case hecHealth:
		return refuse(kindMethodNotAllowed)
	case hecAck:
		return refuse(kindNoAck)
	default:
		return refuse(kindNotFound)
	}
}

// split thoả protocol: /raw tách dòng, mọi đường còn lại đọc sự kiện JSON.
func (hecProtocol) split(r *http.Request, body []byte, hold *publish.Batch) (records, *refusal) {
	if hecPath(r.URL.Path) == hecRaw {
		return splitHECRaw(r.URL, body, hold)
	}
	return splitHECEvents(body, hold)
}

// hecQueryFields là các tham số địa chỉ của /raw được mang theo, theo đúng thứ tự thêm.
var hecQueryFields = [...]string{"host", "source", "sourcetype", "index"}

// splitHECRaw tách thân theo dòng như POST /ingest và gắn phần vỏ từ tham số địa chỉ vào mọi dòng. Phần vỏ lặp ở
// mỗi dòng nên bị trần của cả lô: dòng vượt trần giữ payload, bỏ thuộc tính (T-65). Phần vỏ vào event_id qua mã băm
// của nó (ADR-0036), tính một lần: băm lại 16 KiB tham số ở mỗi dòng là 160 MiB cho một lô.
func splitHECRaw(u *url.URL, body []byte, hold *publish.Batch) (records, *refusal) {
	lines, ok := splitLines(body, maxRecordsPerBatch)
	switch {
	case !ok:
		return records{}, refuse(kindTooManyRecords)
	case len(lines) == 0:
		return records{}, refuse(kindEmptyBody)
	}
	query := u.Query()
	var attrs attributes
	sent := url.Values{}
	for _, name := range hecQueryFields {
		if v := query.Get(name); v != "" {
			attrs.add(name, v)
			sent.Set(name, v)
		}
	}
	if len(sent) == 0 {
		return lineRecords(lines), nil
	}
	digest := sha256.Sum256([]byte(sent.Encode()))
	kept := min(len(lines), maxBatchAttributeBytes/max(attrs.size, 1))
	if err := hold.Grow(int64(kept) * int64(attrs.size)); err != nil {
		return records{}, holdRefusal(err)
	}
	return records{n: len(lines), at: func(i int) envelope.Item {
		data := lines[i].data
		id := make([]byte, 0, len(data)+1+len(digest))
		id = append(append(append(id, data...), 0), digest[:]...)
		it := envelope.Item{Line: lines[i].no, Payload: data, ID: id}
		switch {
		case i >= kept:
			it.Problem = problemBatchLimit
		case attrs.cut:
			it.Attributes, it.Problem = attrs.m, problemAttrLimit
		default:
			it.Attributes = attrs.m
		}
		return it
	}}, nil
}

// splitHECEvents đọc thân là các đối tượng JSON nối nhau hay một mảng đối tượng, mỗi đối tượng một sự kiện. Đọc hết và
// kiểm phần đuôi trước khi trả, vì lô được nhận hết hoặc không nhận gì (ADR-0029): JSON hỏng ở sự kiện thứ n là 400
// mang invalid-event-number = n, và không sự kiện nào vào Kafka. Dừng ngay khi quá trần số sự kiện.
//
// Mỗi sự kiện được cắt thẳng từ thân (không giữ thêm bản sao của cả đối tượng); phần phải sao ra (chuỗi "event" đã
// giải, thuộc tính) được giữ chỗ thêm trong ngân sách.
func splitHECEvents(body []byte, hold *publish.Batch) (records, *refusal) {
	trimmed := bytes.TrimLeft(body, jsonSpace)
	if len(trimmed) == 0 {
		return records{}, refuse(kindEmptyBody)
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	array := trimmed[0] == '['
	if array {
		if _, err := dec.Token(); err != nil {
			return records{}, badEvent(0)
		}
	}
	var items []envelope.Item
	var extra int64
	var raw json.RawMessage // dùng lại giữa các sự kiện: Decode ghi đè lên cùng vùng nhớ
	for !array || dec.More() {
		err := dec.Decode(&raw)
		if errors.Is(err, io.EOF) && !array {
			break
		}
		if err != nil {
			return records{}, badEvent(len(items))
		}
		if len(items) == maxRecordsPerBatch {
			return records{}, refuse(kindTooManyRecords)
		}
		end := int(dec.InputOffset())
		it, copied, ok := hecItem(body[end-len(raw) : end])
		if !ok {
			return records{}, badEvent(len(items))
		}
		it.Line = uint64(len(items))
		items = append(items, it)
		extra += copied
	}
	if array {
		if last, err := dec.Token(); err != nil || last != json.Delim(']') {
			return records{}, badEvent(len(items))
		}
		if len(bytes.TrimLeft(body[dec.InputOffset():], jsonSpace)) != 0 {
			return records{}, badEvent(len(items))
		}
	}
	if len(items) == 0 {
		return records{}, refuse(kindEmptyBody)
	}
	if err := hold.Grow(extra); err != nil {
		return records{}, holdRefusal(err)
	}
	return records{n: len(items), at: func(i int) envelope.Item { return items[i] }}, nil
}

// badEvent là 400 của một thân HEC hỏng ở sự kiện thứ n, đếm từ 0.
func badEvent(n int) *refusal {
	return &refusal{kind: kindBadFormat, record: &n, cause: errors.New("malformed HEC event")}
}

// hecObject là các khoá của một sự kiện HEC mà siem-go đọc; khoá khác bị bỏ qua như Splunk làm. Giữ dạng thô để tự
// phân biệt "không ghi", null và sai kiểu.
type hecObject struct {
	Event      json.RawMessage `json:"event"`
	Time       json.RawMessage `json:"time"`
	Host       json.RawMessage `json:"host"`
	Source     json.RawMessage `json:"source"`
	Sourcetype json.RawMessage `json:"sourcetype"`
	Index      json.RawMessage `json:"index"`
	Fields     json.RawMessage `json:"fields"`
}

// hecItem đọc một sự kiện HEC. ok = false khi object không phải một đối tượng JSON. copied là số byte sao ra ngoài
// thân. Đối tượng không có "event" được giữ nguyên làm payload và mang lý do, để một dòng hỏng không làm bên gửi bỏ
// cả lô (INV-04). Lý do đầu tiên được giữ. event_id băm trên cả object, kể cả phần vỏ (ADR-0036).
func hecItem(object []byte) (it envelope.Item, copied int64, ok bool) {
	// Kiểm trước: Unmarshal nhận "null" vào struct mà không báo lỗi.
	if len(object) == 0 || object[0] != '{' {
		return envelope.Item{}, 0, false
	}
	var o hecObject
	if err := json.Unmarshal(object, &o); err != nil {
		return envelope.Item{}, 0, false
	}
	it = envelope.Item{Payload: object, ID: object}
	problem := func(reason string) {
		if it.Problem == "" {
			it.Problem = reason
		}
	}
	switch {
	case o.Event == nil:
		problem(problemNoEvent)
	case string(o.Event) == "null" || string(o.Event) == `""`:
		problem(problemBlankEvent)
	case o.Event[0] == '"':
		var s string
		_ = json.Unmarshal(o.Event, &s) // chuỗi JSON đã qua kiểm của decoder
		it.Payload = []byte(s)
		copied += int64(len(s))
	default:
		it.Payload = o.Event
		copied += int64(len(o.Event))
	}
	when, present, valid := hecTime(o.Time)
	switch {
	case present && !valid:
		problem(problemBadTime)
	case present:
		it.Time = when
	}
	var attrs attributes
	for i, raw := range [...]json.RawMessage{o.Host, o.Source, o.Sourcetype, o.Index} {
		if v := jsonText(raw); v != "" && string(raw) != "null" {
			attrs.add(hecQueryFields[i], v)
		}
	}
	switch {
	case o.Fields == nil || string(o.Fields) == "null":
	case o.Fields[0] == '{':
		addFields(&attrs, o.Fields)
	default:
		problem(problemBadFields)
		attrs.add("fields", jsonText(o.Fields))
	}
	if attrs.cut {
		problem(problemAttrLimit)
	}
	it.Attributes = attrs.m
	return it, copied + attrs.cost(), true
}

// addFields thêm các khoá của "fields" thành thuộc tính "fields.<tên>", theo thứ tự trong thân (cùng byte thì cắt cùng
// chỗ). Đọc từng khoá và dừng khi đủ trần, thay vì giải cả đối tượng vào một map: một thân 4 MiB toàn khoá ngắn sẽ
// thành hàng trăm nghìn mục. fields là một đối tượng JSON đã qua kiểm.
func addFields(attrs *attributes, fields json.RawMessage) {
	dec := json.NewDecoder(bytes.NewReader(fields))
	if _, err := dec.Token(); err != nil {
		return
	}
	var value json.RawMessage
	for dec.More() {
		key, err := dec.Token()
		name, isString := key.(string)
		if err != nil || !isString || dec.Decode(&value) != nil {
			return
		}
		if len(attrs.m) == maxAttributes {
			attrs.cut = true
			return
		}
		attrs.add("fields."+name, jsonText(value))
	}
}

// jsonText đổi một giá trị JSON đã qua kiểm thành chữ của thuộc tính: chuỗi thì chính nó, khác thì JSON viết gọn
// (null thành "null"). raw rỗng thành chuỗi rỗng.
func jsonText(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	if raw[0] == '"' {
		var s string
		_ = json.Unmarshal(raw, &s) // đã qua kiểm của decoder
		return s
	}
	var b bytes.Buffer
	_ = json.Compact(&b, raw) // đã qua kiểm của decoder
	return b.String()
}

// maxHECTime là giây Unix đầu năm 10000: giờ ở phần vỏ phải nằm trước nó.
const maxHECTime = 253_402_300_800

// hecTime đọc "time" của HEC: giây Unix, có thể có phần lẻ, viết là số hay chuỗi. present = false khi không ghi (vắng,
// null hay chuỗi rỗng); valid = false khi ghi mà không đọc được hay ngoài khoảng. Giữ tới micro giây.
func hecTime(raw json.RawMessage) (t time.Time, present, valid bool) {
	s := jsonText(raw)
	if s == "" || string(raw) == "null" {
		return time.Time{}, false, false
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || !(f > 0) || f >= maxHECTime { // !(f > 0) bắt cả NaN
		return time.Time{}, true, false
	}
	sec, frac := math.Modf(f)
	return time.Unix(int64(sec), int64(math.Round(frac*1e6))*1000).UTC(), true, true
}

// hecShape là mã HTTP, code và text của một loại câu trả lời HEC.
type hecShape struct {
	status int
	code   int
	text   string
}

// hecReplies là bảng mã của LLD 10 mục 3.9, chữ theo tài liệu công khai của Splunk. Loại không có ở đây rơi về 503
// code 9: lỗi phía siem-go luôn là 503 để bên gửi giữ lại thay vì bỏ (ca nano số 4). Thân gửi quá chậm cũng vậy, vì
// phần lớn bên gửi HEC bỏ lô khi gặp 408.
var hecReplies = map[refusalKind]hecShape{
	kindUnavailable:         {http.StatusServiceUnavailable, 9, "Server is busy"},
	kindSourceBusy:          {http.StatusServiceUnavailable, 9, "Server is busy"},
	kindOverQuota:           {http.StatusTooManyRequests, 9, "Source is over its quota"},
	kindTimeout:             {http.StatusServiceUnavailable, 9, "Server is busy"},
	kindAccepted:            {http.StatusOK, 0, "Success"},
	kindNoToken:             {http.StatusUnauthorized, 2, "Token is required"},
	kindBadAuth:             {http.StatusUnauthorized, 3, "Invalid authorization"},
	kindRejectedToken:       {http.StatusForbidden, 4, "Invalid token"},
	kindEmptyBody:           {http.StatusBadRequest, 5, "No data"},
	kindBadFormat:           {http.StatusBadRequest, 6, "Invalid data format"},
	kindCorruptGzip:         {http.StatusBadRequest, 6, "Invalid data format"},
	kindUnreadable:          {http.StatusBadRequest, 6, "Invalid data format"},
	kindBadBatchID:          {http.StatusBadRequest, 6, "Invalid data format"},
	kindUnsupportedEncoding: {http.StatusUnsupportedMediaType, 6, "Invalid data format"},
	kindBodyTooLarge:        {http.StatusRequestEntityTooLarge, 6, "Content is too large"},
	kindTooManyRecords:      {http.StatusRequestEntityTooLarge, 6, "Too many events in one request"},
	kindNotFound:            {http.StatusNotFound, 404, "The requested URL was not found on this server."},
	kindMethodNotAllowed:    {http.StatusMethodNotAllowed, 405, "Method not allowed"},
	kindNoAck:               {http.StatusBadRequest, 14, "ACK is disabled"},
	kindHealthy:             {http.StatusOK, 17, "HEC is healthy"},
	kindUnhealthy:           {http.StatusServiceUnavailable, 18, "HEC is unhealthy"},
}

// answer thoả protocol.
func (hecProtocol) answer(r *http.Request, out outcome) answer {
	shape, ok := hecReplies[out.kind]
	if !ok {
		shape = hecReplies[kindUnavailable]
	}
	a := answer{status: shape.status, contentType: "application/json", body: jsonLine(struct {
		Text   string `json:"text"`
		Code   int    `json:"code"`
		Number *int   `json:"invalid-event-number,omitempty"`
	}{shape.text, shape.code, out.record})}
	a.header = map[string]string{}
	switch shape.status {
	case http.StatusUnauthorized:
		a.header["WWW-Authenticate"] = "Splunk"
	case http.StatusMethodNotAllowed:
		a.header["Allow"] = http.MethodPost
		if hecPath(r.URL.Path) == hecHealth {
			a.header["Allow"] = "GET, HEAD"
		}
	case http.StatusServiceUnavailable:
		if out.retry == 0 {
			a.header["Retry-After"] = "1"
		}
	}
	return a
}
