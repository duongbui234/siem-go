package ingest

import (
	"bytes"
	"errors"

	collogspb "go.opentelemetry.io/proto/slim/otlp/collector/logs/v1"
	commonpb "go.opentelemetry.io/proto/slim/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/slim/otlp/logs/v1"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/duongbui234/siem-go/internal/ingest/publish"
)

// Trần của một thân OTLP (LLD 10 mục 5, T-23). Protobuf rỗng tốn 2 byte trên dây mà gần 100 byte trong bộ nhớ, nên
// trần thân 4 MiB không chặn được: phải đếm số giá trị TRƯỚC khi giải.
const (
	// maxOTLPValues là số message và phần tử lặp của cả thân (protobuf), hay số đối tượng JSON.
	maxOTLPValues = 1_000_000
	// maxAnyDepth là số tầng AnyValue lồng nhau.
	maxAnyDepth = 100
	// maxJSONDepth là số tầng ngoặc của thân JSON: mỗi tầng AnyValue tốn bốn tầng ở dạng kvlist.
	maxJSONDepth = 4*maxAnyDepth + 100
	// valueBytes là số byte giữ chỗ trong ngân sách chung cho mỗi giá trị, trong lúc giải.
	valueBytes = 96
)

// Lỗi của bước đếm; errTooDeep và lỗi cú pháp đều là 400.
var (
	errTooManyValues = errors.New("too many nested values")
	errTooDeep       = errors.New("values are nested too deeply")
)

// otlpRequest là một lô đã giải, dù tới bằng protobuf hay JSON.
type otlpRequest struct {
	logs *collogspb.ExportLogsServiceRequest
	// rawIDs giữ traceId, spanId (theo thứ tự đó) mà bên gửi viết không phải hex; chỉ JSON có được thứ này, vì
	// protobuf mang byte.
	rawIDs map[*logspb.LogRecord][2]string
}

// Mô tả của những message mà bước đếm phải nhận ra.
var (
	anyValueDesc  = (&commonpb.AnyValue{}).ProtoReflect().Descriptor()
	logRecordDesc = (&logspb.LogRecord{}).ProtoReflect().Descriptor()
	requestDesc   = (&collogspb.ExportLogsServiceRequest{}).ProtoReflect().Descriptor()
)

// otlpCount là kết quả đếm một thân protobuf.
type otlpCount struct{ values, records int }

// countProtobuf đi qua dạng dây theo lược đồ md mà không cấp phát, đếm message, phần tử lặp và bản ghi log, và dừng
// ngay khi quá một trần. Chỉ đệ quy vào trường message đã biết; chỗ đệ quy duy nhất của lược đồ là AnyValue, nên trần
// maxAnyDepth cũng là trần đệ quy của hàm. depth là số AnyValue đang bọc ngoài b.
func countProtobuf(b []byte, md protoreflect.MessageDescriptor, depth int, c *otlpCount) error {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return errOTLPBody
		}
		b = b[n:]
		field := md.Fields().ByNumber(num)
		if field == nil || field.Kind() != protoreflect.MessageKind || typ != protowire.BytesType {
			if field != nil && field.IsList() {
				c.values++
			}
			if n = protowire.ConsumeFieldValue(num, typ, b); n < 0 {
				return errOTLPBody
			}
			b = b[n:]
		} else {
			inner, n := protowire.ConsumeBytes(b)
			if n < 0 {
				return errOTLPBody
			}
			b = b[n:]
			c.values++
			child, childDepth := field.Message(), depth
			switch child {
			case anyValueDesc:
				if childDepth++; childDepth > maxAnyDepth {
					return errTooDeep
				}
			case logRecordDesc:
				if c.records++; c.records > maxRecordsPerBatch {
					return errTooManyRecords
				}
			}
			if c.values > maxOTLPValues {
				return errTooManyValues
			}
			if err := countProtobuf(inner, child, childDepth, c); err != nil {
				return err
			}
		}
		if c.values > maxOTLPValues {
			return errTooManyValues
		}
	}
	return nil
}

// countJSON đếm đối tượng và độ sâu ngoặc của một thân JSON, không cấp phát và không kiểm cú pháp: chỉ để chặn trước
// khi giải. Ngoặc trong chuỗi không tính.
func countJSON(b []byte) (objects int, err error) {
	depth, inString := 0, false
	for i := 0; i < len(b); i++ {
		if inString {
			switch b[i] {
			case '\\':
				i++
			case '"':
				inString = false
			}
			continue
		}
		switch b[i] {
		case '"':
			inString = true
		case '{':
			if objects++; objects > maxOTLPValues {
				return objects, errTooManyValues
			}
			depth++
		case '[':
			depth++
		case '}', ']':
			depth--
		}
		if depth > maxJSONDepth {
			return objects, errTooDeep
		}
	}
	return objects, nil
}

// decodeOTLP đọc thân kiểu contentType thành một lô. Đếm trước, giữ chỗ cho cấu trúc sắp dựng, rồi mới giải
// (ADR-0029). transient là số byte vừa giữ, người gọi trả lại khi cấu trúc đã thành rác.
func decodeOTLP(contentType string, body []byte, hold *publish.Batch) (req otlpRequest, transient int64, ref *refusal) {
	var values int
	var err error
	if contentType == contentProtobuf {
		var c otlpCount
		err = countProtobuf(body, requestDesc, 0, &c)
		values = c.values
	} else {
		values, err = countJSON(body)
		values *= 2 // bản giải trung gian cộng cấu trúc protobuf
	}
	if err != nil {
		return req, 0, otlpRefusal(err)
	}
	transient = int64(values) * valueBytes
	if err := hold.Grow(transient); err != nil {
		return req, 0, holdRefusal(err)
	}
	if contentType == contentProtobuf {
		req.logs = &collogspb.ExportLogsServiceRequest{}
		// Trường lạ bị bỏ, để cùng một lô ra cùng event_id dù đi bằng protobuf hay JSON.
		err = proto.UnmarshalOptions{DiscardUnknown: true}.Unmarshal(body, req.logs)
	} else {
		req, err = decodeOTLPJSON(bytes.TrimLeft(body, jsonSpace))
	}
	if err != nil {
		return req, 0, otlpRefusal(err)
	}
	return req, transient, nil
}

// otlpRefusal đổi lỗi đếm hay giải thành refusal. Nguyên nhân ghi log là câu cố định: lỗi của bộ giải có thể chép byte
// của thân (T-11).
func otlpRefusal(err error) *refusal {
	switch {
	case errors.Is(err, errTooManyRecords):
		return refuse(kindTooManyRecords)
	case errors.Is(err, errTooManyValues):
		return refuse(kindTooManyValues)
	case errors.Is(err, errTooDeep):
		return &refusal{kind: kindBadFormat, detail: "Values may nest at most 100 levels.", cause: errTooDeep}
	default:
		return &refusal{kind: kindBadFormat, cause: errOTLPBody}
	}
}
