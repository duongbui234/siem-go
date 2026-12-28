package ingest

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"

	collogspb "go.opentelemetry.io/proto/slim/otlp/collector/logs/v1"
	commonpb "go.opentelemetry.io/proto/slim/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/slim/otlp/logs/v1"
	resourcepb "go.opentelemetry.io/proto/slim/otlp/resource/v1"
)

// Bộ giải OTLP/JSON. Không dùng protojson: nó đọc traceId hex như base64 và không báo lỗi, nên mã vết sai mà không ai
// biết. Quy ước của OTLP/JSON: tên lowerCamelCase, traceId và spanId hex, số 64 bit là số hay chuỗi, enum là số, bytes
// base64, trường lạ bỏ qua. Giải vào các struct json* rồi đổi sang cùng struct protobuf, để từ đó chỉ còn một đường.
//
// Mọi trường lặp là slice con trỏ: "null" trong mảng bị từ chối, vì nếu cho qua thì 5 byte thành một message.

type jsonLogs struct {
	ResourceLogs []*jsonResourceLogs `json:"resourceLogs"`
}

type jsonResourceLogs struct {
	Resource  *jsonResource    `json:"resource"`
	ScopeLogs []*jsonScopeLogs `json:"scopeLogs"`
}

type jsonResource struct {
	Attributes             []*jsonKeyValue  `json:"attributes"`
	DroppedAttributesCount jsonUint32       `json:"droppedAttributesCount"`
	EntityRefs             []*jsonEntityRef `json:"entityRefs"`
}

type jsonEntityRef struct {
	SchemaURL       string   `json:"schemaUrl"`
	Type            string   `json:"type"`
	IDKeys          []string `json:"idKeys"`
	DescriptionKeys []string `json:"descriptionKeys"`
}

type jsonScopeLogs struct {
	Scope      *jsonScope       `json:"scope"`
	LogRecords []*jsonLogRecord `json:"logRecords"`
}

type jsonScope struct {
	Name                   string          `json:"name"`
	Version                string          `json:"version"`
	Attributes             []*jsonKeyValue `json:"attributes"`
	DroppedAttributesCount jsonUint32      `json:"droppedAttributesCount"`
}

type jsonLogRecord struct {
	TimeUnixNano           jsonUint64      `json:"timeUnixNano"`
	ObservedTimeUnixNano   jsonUint64      `json:"observedTimeUnixNano"`
	SeverityNumber         jsonEnum        `json:"severityNumber"`
	SeverityText           string          `json:"severityText"`
	Body                   *jsonAnyValue   `json:"body"`
	Attributes             []*jsonKeyValue `json:"attributes"`
	DroppedAttributesCount jsonUint32      `json:"droppedAttributesCount"`
	Flags                  jsonUint32      `json:"flags"`
	TraceID                string          `json:"traceId"`
	SpanID                 string          `json:"spanId"`
	EventName              string          `json:"eventName"`
}

type jsonKeyValue struct {
	Key         string        `json:"key"`
	Value       *jsonAnyValue `json:"value"`
	KeyStrindex jsonEnum      `json:"keyStrindex"`
}

type jsonAnyValue struct {
	StringValue         *string     `json:"stringValue"`
	BoolValue           *bool       `json:"boolValue"`
	IntValue            *jsonInt64  `json:"intValue"`
	DoubleValue         *jsonDouble `json:"doubleValue"`
	ArrayValue          *jsonArray  `json:"arrayValue"`
	KvlistValue         *jsonKvlist `json:"kvlistValue"`
	BytesValue          *jsonBytes  `json:"bytesValue"`
	StringValueStrindex *jsonEnum   `json:"stringValueStrindex"`
}

type jsonArray struct {
	Values []*jsonAnyValue `json:"values"`
}

type jsonKvlist struct {
	Values []*jsonKeyValue `json:"values"`
}

// numberText bỏ dấu nháy của một số viết dạng chuỗi; ok = false khi là null, để trường giữ giá trị zero.
func numberText(b []byte) (s string, ok bool, err error) {
	if string(b) == "null" {
		return "", false, nil
	}
	if len(b) > 0 && b[0] == '"' {
		if err := json.Unmarshal(b, &s); err != nil {
			return "", false, errOTLPBody
		}
		return s, true, nil
	}
	return string(b), true, nil
}

// jsonInt64 là int64 viết dạng số hay chuỗi.
type jsonInt64 int64

// UnmarshalJSON thoả json.Unmarshaler.
func (v *jsonInt64) UnmarshalJSON(b []byte) error {
	s, ok, err := numberText(b)
	if !ok {
		return err
	}
	n, err := strconv.ParseInt(s, 10, 64)
	*v = jsonInt64(n)
	return err
}

// jsonUint64 là uint64 viết dạng số hay chuỗi.
type jsonUint64 uint64

// UnmarshalJSON thoả json.Unmarshaler.
func (v *jsonUint64) UnmarshalJSON(b []byte) error {
	s, ok, err := numberText(b)
	if !ok {
		return err
	}
	n, err := strconv.ParseUint(s, 10, 64)
	*v = jsonUint64(n)
	return err
}

// jsonUint32 là uint32 viết dạng số hay chuỗi.
type jsonUint32 uint32

// UnmarshalJSON thoả json.Unmarshaler.
func (v *jsonUint32) UnmarshalJSON(b []byte) error {
	s, ok, err := numberText(b)
	if !ok {
		return err
	}
	n, err := strconv.ParseUint(s, 10, 32)
	*v = jsonUint32(n)
	return err
}

// jsonEnum là enum (hay int32) của OTLP/JSON: chỉ nhận số, không nhận tên.
type jsonEnum int32

// UnmarshalJSON thoả json.Unmarshaler.
func (v *jsonEnum) UnmarshalJSON(b []byte) error {
	if string(b) == "null" {
		return nil
	}
	n, err := strconv.ParseInt(string(b), 10, 32)
	*v = jsonEnum(n)
	return err
}

// jsonDouble là double viết dạng số hay chuỗi, gồm "NaN", "Infinity", "-Infinity".
type jsonDouble float64

// UnmarshalJSON thoả json.Unmarshaler.
func (v *jsonDouble) UnmarshalJSON(b []byte) error {
	s, ok, err := numberText(b)
	if !ok {
		return err
	}
	n, err := strconv.ParseFloat(s, 64)
	*v = jsonDouble(n)
	return err
}

// jsonBytes là bytes viết base64, chuẩn hay an toàn cho URL, có hay không có đệm "=".
type jsonBytes []byte

// UnmarshalJSON thoả json.Unmarshaler.
func (v *jsonBytes) UnmarshalJSON(b []byte) error {
	if string(b) == "null" {
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return errOTLPBody
	}
	s = strings.TrimRight(s, "=")
	enc := base64.RawStdEncoding
	if strings.ContainsAny(s, "-_") {
		enc = base64.RawURLEncoding
	}
	out, err := enc.DecodeString(s)
	*v = out
	return err
}

// decodeOTLPJSON giải một thân OTLP/JSON. body đã bỏ khoảng trắng đầu và đã qua countJSON.
func decodeOTLPJSON(body []byte) (otlpRequest, error) {
	req := otlpRequest{logs: &collogspb.ExportLogsServiceRequest{}}
	// Unmarshal nhận "null" mà không báo lỗi.
	if !bytes.HasPrefix(body, []byte("{")) {
		return req, errOTLPBody
	}
	var in jsonLogs
	if err := json.Unmarshal(body, &in); err != nil {
		return req, errOTLPBody
	}
	for _, rl := range in.ResourceLogs {
		if rl == nil {
			return req, errOTLPBody
		}
		out := &logspb.ResourceLogs{}
		if r := rl.Resource; r != nil {
			attrs, err := keyValues(r.Attributes, 0)
			if err != nil {
				return req, err
			}
			out.Resource = &resourcepb.Resource{Attributes: attrs, DroppedAttributesCount: uint32(r.DroppedAttributesCount)}
			for _, e := range r.EntityRefs {
				if e == nil {
					return req, errOTLPBody
				}
				out.Resource.EntityRefs = append(out.Resource.EntityRefs, &commonpb.EntityRef{
					SchemaUrl: e.SchemaURL, Type: e.Type, IdKeys: e.IDKeys, DescriptionKeys: e.DescriptionKeys,
				})
			}
		}
		for _, sl := range rl.ScopeLogs {
			if sl == nil {
				return req, errOTLPBody
			}
			scope := &logspb.ScopeLogs{}
			if s := sl.Scope; s != nil {
				attrs, err := keyValues(s.Attributes, 0)
				if err != nil {
					return req, err
				}
				scope.Scope = &commonpb.InstrumentationScope{
					Name: s.Name, Version: s.Version, Attributes: attrs, DroppedAttributesCount: uint32(s.DroppedAttributesCount),
				}
			}
			for _, lr := range sl.LogRecords {
				if lr == nil {
					return req, errOTLPBody
				}
				rec, raw, err := logRecord(lr)
				if err != nil {
					return req, err
				}
				if raw != [2]string{} {
					if req.rawIDs == nil {
						req.rawIDs = map[*logspb.LogRecord][2]string{}
					}
					req.rawIDs[rec] = raw
				}
				scope.LogRecords = append(scope.LogRecords, rec)
			}
			out.ScopeLogs = append(out.ScopeLogs, scope)
		}
		req.logs.ResourceLogs = append(req.logs.ResourceLogs, out)
	}
	return req, nil
}

// logRecord đổi một bản ghi JSON sang protobuf. raw là traceId, spanId viết không phải hex: bản ghi vẫn được nhận,
// bước dựng bản ghi giữ chữ đã gửi và gắn cờ (INV-04).
func logRecord(in *jsonLogRecord) (out *logspb.LogRecord, raw [2]string, err error) {
	attrs, err := keyValues(in.Attributes, 0)
	if err != nil {
		return nil, raw, err
	}
	out = &logspb.LogRecord{
		TimeUnixNano:           uint64(in.TimeUnixNano),
		ObservedTimeUnixNano:   uint64(in.ObservedTimeUnixNano),
		SeverityNumber:         logspb.SeverityNumber(in.SeverityNumber),
		SeverityText:           in.SeverityText,
		Attributes:             attrs,
		DroppedAttributesCount: uint32(in.DroppedAttributesCount),
		Flags:                  uint32(in.Flags),
		EventName:              in.EventName,
	}
	if in.Body != nil {
		if out.Body, err = anyValue(in.Body, 1); err != nil {
			return nil, raw, err
		}
	}
	if out.TraceId, err = hex.DecodeString(in.TraceID); err != nil {
		out.TraceId, raw[0] = nil, in.TraceID
	}
	if out.SpanId, err = hex.DecodeString(in.SpanID); err != nil {
		out.SpanId, raw[1] = nil, in.SpanID
	}
	return out, raw, nil
}

// keyValues đổi một danh sách thuộc tính. depth là số AnyValue đang bọc ngoài danh sách.
func keyValues(in []*jsonKeyValue, depth int) ([]*commonpb.KeyValue, error) {
	var out []*commonpb.KeyValue
	for _, kv := range in {
		if kv == nil {
			return nil, errOTLPBody
		}
		next := &commonpb.KeyValue{Key: kv.Key, KeyStrindex: int32(kv.KeyStrindex)}
		if kv.Value != nil {
			v, err := anyValue(kv.Value, depth+1)
			if err != nil {
				return nil, err
			}
			next.Value = v
		}
		out = append(out, next)
	}
	return out, nil
}

// anyValue đổi một AnyValue ở tầng depth (tính cả nó). Đối tượng không đặt giá trị nào là AnyValue rỗng, hợp lệ; đặt
// hai giá trị là thân hỏng, vì oneof chỉ giữ được một.
func anyValue(in *jsonAnyValue, depth int) (*commonpb.AnyValue, error) {
	if depth > maxAnyDepth {
		return nil, errTooDeep
	}
	out, set := &commonpb.AnyValue{}, 0
	if in.StringValue != nil {
		out.Value, set = &commonpb.AnyValue_StringValue{StringValue: *in.StringValue}, set+1
	}
	if in.BoolValue != nil {
		out.Value, set = &commonpb.AnyValue_BoolValue{BoolValue: *in.BoolValue}, set+1
	}
	if in.IntValue != nil {
		out.Value, set = &commonpb.AnyValue_IntValue{IntValue: int64(*in.IntValue)}, set+1
	}
	if in.DoubleValue != nil {
		out.Value, set = &commonpb.AnyValue_DoubleValue{DoubleValue: float64(*in.DoubleValue)}, set+1
	}
	if in.BytesValue != nil {
		out.Value, set = &commonpb.AnyValue_BytesValue{BytesValue: *in.BytesValue}, set+1
	}
	if in.StringValueStrindex != nil {
		out.Value, set = &commonpb.AnyValue_StringValueStrindex{StringValueStrindex: int32(*in.StringValueStrindex)}, set+1
	}
	if in.ArrayValue != nil {
		a := &commonpb.ArrayValue{}
		for _, e := range in.ArrayValue.Values {
			if e == nil {
				return nil, errOTLPBody
			}
			v, err := anyValue(e, depth+1)
			if err != nil {
				return nil, err
			}
			a.Values = append(a.Values, v)
		}
		out.Value, set = &commonpb.AnyValue_ArrayValue{ArrayValue: a}, set+1
	}
	if in.KvlistValue != nil {
		kvs, err := keyValues(in.KvlistValue.Values, depth)
		if err != nil {
			return nil, err
		}
		out.Value, set = &commonpb.AnyValue_KvlistValue{KvlistValue: &commonpb.KeyValueList{Values: kvs}}, set+1
	}
	if set > 1 {
		return nil, errOTLPBody
	}
	return out, nil
}
