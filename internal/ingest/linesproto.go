package ingest

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/ingest/envelope"
	"github.com/duongbui234/siem-go/internal/ingest/identity"
	"github.com/duongbui234/siem-go/internal/ingest/publish"
)

// linesProtocol là POST /ingest (LLD 03 mục 3.8): token Bearer, mỗi dòng (hay phần tử mảng JSON) là một bản ghi, câu
// trả lời là problem+json.
type linesProtocol struct{}

// name thoả protocol.
func (linesProtocol) name() string { return "lines" }

// channel thoả protocol.
func (linesProtocol) channel() ingestv1.Channel { return ingestv1.Channel_CHANNEL_HTTP }

// token thoả protocol.
func (linesProtocol) token(r *http.Request) ([32]byte, *refusal) { return bearer(r.Header) }

// check thoả protocol.
func (linesProtocol) check(r *http.Request) *refusal {
	if r.URL.Path != ingestPath {
		return refuse(kindNotFound)
	}
	if r.Method != http.MethodPost {
		return refuse(kindMethodNotAllowed)
	}
	return nil
}

// split thoả protocol: mỗi dòng có nội dung, hay mỗi phần tử của mảng JSON, là một bản ghi; payload và phần băm ra
// event_id là cùng một đoạn của thân, nên không cần giữ thêm byte nào.
func (linesProtocol) split(r *http.Request, body []byte, _ *publish.Batch) (records, *refusal) {
	lines, err := splitBody(r.Header.Get("Content-Type"), body, maxRecordsPerBatch)
	switch {
	case errors.Is(err, errTooManyRecords):
		return records{}, refuse(kindTooManyRecords)
	case err != nil:
		return records{}, &refusal{
			kind:   kindBadArray,
			detail: "The array must be closed, nest no deeper than 10,000 levels and have nothing after the final ].",
			cause:  err,
		}
	case len(lines) == 0:
		return records{}, refuse(kindEmptyBody)
	}
	return lineRecords(lines), nil
}

// lineRecords đọc dòng đã tách như bản ghi: payload và phần băm là chính dòng đó.
func lineRecords(lines []line) records {
	return records{n: len(lines), at: func(i int) envelope.Item {
		return envelope.Item{Line: lines[i].no, Payload: lines[i].data, ID: lines[i].data}
	}}
}

// accepted là thân của 200.
type accepted struct {
	Batch    string `json:"batch"`
	Accepted int    `json:"accepted"`
	// Truncated là số dòng bị cắt ở envelope.MaxRecordBytes.
	Truncated int `json:"truncated,omitempty"`
}

// problemShape là mã HTTP, đuôi "type" và "title" của một loại từ chối ở POST /ingest.
type problemShape struct {
	status int
	kind   string
	title  string
}

// lineProblems là bảng lỗi của LLD 03 mục 3.8. Loại không có ở đây rơi về 503: thiếu một dòng ở bảng thì nguồn gửi lại,
// không mất gì.
var lineProblems = map[refusalKind]problemShape{
	kindUnavailable:      {http.StatusServiceUnavailable, contract.ProblemUnavailable, "Cannot accept logs right now"},
	kindSourceBusy:       {http.StatusTooManyRequests, contract.ProblemSourceBusy, "Source is sending too fast"},
	kindOverQuota:        {http.StatusTooManyRequests, contract.ProblemOverQuota, "Too Many Requests"},
	kindNoToken:          {http.StatusUnauthorized, contract.ProblemUnauthenticated, "A valid Authorization: Bearer token is required"},
	kindBadAuth:          {http.StatusUnauthorized, contract.ProblemUnauthenticated, "A valid Authorization: Bearer token is required"},
	kindRejectedToken:    {http.StatusUnauthorized, contract.ProblemUnauthenticated, "A valid Authorization: Bearer token is required"},
	kindNotFound:         {http.StatusNotFound, contract.ProblemNotFound, "No such path"},
	kindMethodNotAllowed: {http.StatusMethodNotAllowed, contract.ProblemMethodNotAllowed, "This path accepts POST only"},
	kindUnsupportedEncoding: {
		http.StatusUnsupportedMediaType, contract.ProblemUnsupportedEncoding, "Only gzip compression is accepted",
	},
	kindBadBatchID: {
		http.StatusBadRequest, contract.ProblemBadIdempotencyKey,
		"Idempotency-Key must be a single header of 1 to 128 printable ASCII characters",
	},
	kindBodyTooLarge:   {http.StatusRequestEntityTooLarge, contract.ProblemBodyTooLarge, "Body is limited to 4 MiB"},
	kindTooManyRecords: {http.StatusRequestEntityTooLarge, contract.ProblemTooManyRecords, "A batch holds at most 10,000 records"},
	kindEmptyBody:      {http.StatusBadRequest, contract.ProblemEmptyBody, "Body has no records"},
	kindBadArray:       {http.StatusBadRequest, contract.ProblemBadJSONArray, "Body is not a valid JSON array"},
	kindCorruptGzip:    {http.StatusBadRequest, contract.ProblemUnreadableBody, "Body is not a valid gzip stream"},
	kindTimeout:        {http.StatusRequestTimeout, contract.ProblemRequestTimeout, "Body arrived too slowly"},
	kindUnreadable:     {http.StatusBadRequest, contract.ProblemUnreadableBody, "Could not read the whole body"},
}

// answer thoả protocol: 200 là JSON, lỗi là problem+json (RFC 9457).
func (linesProtocol) answer(_ *http.Request, out outcome) answer {
	if out.kind == kindAccepted {
		return answer{
			status: http.StatusOK, contentType: "application/json",
			body: jsonLine(accepted{Batch: out.batch, Accepted: out.lines, Truncated: out.truncated}),
		}
	}
	shape, ok := lineProblems[out.kind]
	if !ok {
		shape = lineProblems[kindUnavailable]
	}
	a := answer{status: shape.status, contentType: "application/problem+json", body: jsonLine(struct {
		Type   string `json:"type"`
		Title  string `json:"title"`
		Status int    `json:"status"`
		Detail string `json:"detail,omitempty"`
	}{shape.kind, shape.title, shape.status, out.detail})}
	switch shape.status {
	case http.StatusUnauthorized:
		a.header = map[string]string{"WWW-Authenticate": "Bearer"}
	case http.StatusMethodNotAllowed:
		a.header = map[string]string{"Allow": http.MethodPost}
	}
	return a
}

// jsonLine viết v thành một dòng JSON có "\n" ở cuối, cho thân trả lời. v chỉ được gồm chuỗi và số, nên Marshal
// không lỗi được.
func jsonLine(v any) []byte {
	b, _ := json.Marshal(v)
	return append(b, '\n')
}

// bearer lấy mã băm của token trong header Authorization. Đúng một header, dạng "Bearer sgo_…": hai header thì proxy
// phía trước và siem-go có thể chọn hai cái khác nhau.
func bearer(h http.Header) ([32]byte, *refusal) {
	values := h.Values("Authorization")
	switch len(values) {
	case 0:
		return [32]byte{}, refuse(kindNoToken)
	case 1:
	default:
		return [32]byte{}, refuse(kindBadAuth)
	}
	scheme, token, found := strings.Cut(values[0], " ")
	if !found || !strings.EqualFold(scheme, "Bearer") || !strings.HasPrefix(token, identity.TokenPrefix) {
		return [32]byte{}, refuse(kindBadAuth)
	}
	return identity.TokenSum(token), nil
}
