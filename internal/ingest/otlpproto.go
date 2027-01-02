package ingest

import (
	"errors"
	"mime"
	"net/http"

	"google.golang.org/protobuf/encoding/protowire"

	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/ingest/publish"
)

// otlpPath là đường nhận log của OTLP/HTTP, đúng chữ của đặc tả. Đường khác dưới /v1 rơi vào POST /ingest và là 404.
const otlpPath = "/v1/logs"

// Hai kiểu nội dung của OTLP/HTTP.
const (
	contentProtobuf = "application/x-protobuf"
	contentJSON     = "application/json"
)

// otlpProtocol là cửa nhận log của OpenTelemetry (LLD 10 mục 3.10): token Bearer, thân là ExportLogsServiceRequest
// bằng protobuf hay JSON, trả lời bằng phản hồi rỗng hay google.rpc.Status cùng kiểu. Không có trạng thái.
type otlpProtocol struct{}

// name thoả protocol.
func (otlpProtocol) name() string { return "otlp" }

// channel thoả protocol.
func (otlpProtocol) channel() ingestv1.Channel { return ingestv1.Channel_CHANNEL_OTLP_HTTP }

// token thoả protocol.
func (otlpProtocol) token(r *http.Request) ([32]byte, *refusal) { return bearer(r.Header) }

// check thoả protocol.
func (otlpProtocol) check(r *http.Request) *refusal {
	if r.Method != http.MethodPost {
		return refuse(kindMethodNotAllowed)
	}
	if otlpType(r.Header) == "" {
		return refuse(kindUnsupportedType)
	}
	return nil
}

// otlpType trả kiểu nội dung của yêu cầu, bỏ tham số như charset; rỗng là kiểu OTLP không nói.
func otlpType(h http.Header) string {
	media, _, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil || media != contentProtobuf && media != contentJSON {
		return ""
	}
	return media
}

// split thoả protocol.
func (otlpProtocol) split(r *http.Request, body []byte, hold *publish.Batch) (records, *refusal) {
	req, transient, ref := decodeOTLP(otlpType(r.Header), body, hold)
	if ref != nil {
		return records{}, ref
	}
	return buildOTLP(req, hold, transient)
}

// otlpShape là mã HTTP, mã gRPC và câu của một loại từ chối ở POST /v1/logs.
type otlpShape struct {
	status  int
	code    int32
	message string
}

// Mã gRPC dùng trong google.rpc.Status. Khai tại chỗ để không kéo gRPC vào binary.
const (
	grpcInvalidArgument   = 3
	grpcNotFound          = 5
	grpcResourceExhausted = 8
	grpcUnimplemented     = 12
	grpcUnavailable       = 14
	grpcUnauthenticated   = 16
)

// otlpReplies là bảng từ chối của cửa OTLP. Loại không có ở đây rơi về 503: exporter otlphttp của Collector chỉ gửi
// lại khi gặp 429, 502, 503, 504, còn mọi mã khác làm nó bỏ lô (ca nano số 4). Thân tới quá chậm cũng là 503: đặc tả
// OTLP có liệt 408 là gửi lại được, nhưng exporter đó thì bỏ lô (đọc mã của nó ngày 29/12/2026).
var otlpReplies = map[refusalKind]otlpShape{
	kindUnavailable:         {http.StatusServiceUnavailable, grpcUnavailable, "cannot accept logs right now"},
	kindSourceBusy:          {http.StatusServiceUnavailable, grpcUnavailable, "source is sending too fast"},
	kindOverQuota:           {http.StatusTooManyRequests, grpcResourceExhausted, "source is over its quota"},
	kindNoToken:             {http.StatusUnauthorized, grpcUnauthenticated, "a valid Authorization: Bearer token is required"},
	kindBadAuth:             {http.StatusUnauthorized, grpcUnauthenticated, "a valid Authorization: Bearer token is required"},
	kindRejectedToken:       {http.StatusUnauthorized, grpcUnauthenticated, "a valid Authorization: Bearer token is required"},
	kindNotFound:            {http.StatusNotFound, grpcNotFound, "no such path"},
	kindMethodNotAllowed:    {http.StatusMethodNotAllowed, grpcUnimplemented, "this path accepts POST only"},
	kindUnsupportedType:     {http.StatusUnsupportedMediaType, grpcInvalidArgument, "Content-Type must be application/x-protobuf or application/json"},
	kindUnsupportedEncoding: {http.StatusUnsupportedMediaType, grpcInvalidArgument, "only gzip compression is accepted"},
	kindBadBatchID:          {http.StatusBadRequest, grpcInvalidArgument, "Idempotency-Key must be a single header of 1 to 128 printable ASCII characters"},
	kindBadFormat:           {http.StatusBadRequest, grpcInvalidArgument, "body is not a valid ExportLogsServiceRequest"},
	kindCorruptGzip:         {http.StatusBadRequest, grpcInvalidArgument, "body is not a valid gzip stream"},
	kindUnreadable:          {http.StatusBadRequest, grpcInvalidArgument, "could not read the whole body"},
	kindBodyTooLarge:        {http.StatusRequestEntityTooLarge, grpcResourceExhausted, "body is limited to 4 MiB after decompression"},
	kindTooManyRecords:      {http.StatusRequestEntityTooLarge, grpcResourceExhausted, "a batch holds at most 10,000 log records"},
	kindTooManyValues:       {http.StatusRequestEntityTooLarge, grpcResourceExhausted, "a batch holds at most 1,000,000 nested values"},
	kindTimeout:             {http.StatusServiceUnavailable, grpcUnavailable, "body arrived too slowly"},
}

// answer thoả protocol. 200 là ExportLogsServiceResponse rỗng, không đặt partial_success: siem-go nhận cả lô hoặc
// không nhận gì. Lỗi là google.rpc.Status cùng kiểu nội dung với yêu cầu; kiểu lạ thì trả JSON cho người đọc được.
func (otlpProtocol) answer(r *http.Request, out outcome) answer {
	kind := otlpType(r.Header)
	if kind == "" {
		kind = contentJSON
	}
	if out.kind == kindAccepted {
		a := answer{status: http.StatusOK, contentType: kind}
		if kind == contentJSON {
			a.body = []byte("{}\n")
		}
		return a
	}
	shape, ok := otlpReplies[out.kind]
	if !ok {
		shape = otlpReplies[kindUnavailable]
	}
	message := shape.message
	if out.detail != "" {
		message += ". " + out.detail
	}
	a := answer{status: shape.status, contentType: kind, header: map[string]string{}}
	if kind == contentJSON {
		a.body = jsonLine(struct {
			Code    int32  `json:"code"`
			Message string `json:"message"`
		}{shape.code, message})
	} else {
		a.body = rpcStatus(shape.code, message)
	}
	switch shape.status {
	case http.StatusUnauthorized:
		a.header["WWW-Authenticate"] = "Bearer"
	case http.StatusMethodNotAllowed:
		a.header["Allow"] = http.MethodPost
	case http.StatusServiceUnavailable:
		if out.retry == 0 {
			a.header["Retry-After"] = "1"
		}
	}
	return a
}

// rpcStatus mã hoá google.rpc.Status {code = 1, message = 2} bằng protowire: hai trường không đáng thêm một thư viện.
func rpcStatus(code int32, message string) []byte {
	b := protowire.AppendTag(nil, 1, protowire.VarintType)
	b = protowire.AppendVarint(b, uint64(code)) //nolint:gosec // G115: mã gRPC dương và nhỏ
	b = protowire.AppendTag(b, 2, protowire.BytesType)
	return protowire.AppendString(b, message)
}

// errOTLPBody là nguyên nhân chung ghi vào log khi thân OTLP hỏng. Không bọc lỗi của bộ giải vì nó có thể chép byte
// của thân (T-11).
var errOTLPBody = errors.New("malformed OTLP body")
