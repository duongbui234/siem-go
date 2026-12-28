package ingest

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	commonpb "go.opentelemetry.io/proto/slim/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/slim/otlp/logs/v1"
	"google.golang.org/protobuf/proto"

	"github.com/duongbui234/siem-go/internal/ingest/envelope"
	"github.com/duongbui234/siem-go/internal/ingest/publish"
)

// Lý do phần vỏ hỏng riêng của OTLP (xem attrs.go).
const (
	problemTraceID = "invalid trace id"
	problemSpanID  = "invalid span id"
)

// Độ dài đúng của mã vết theo W3C Trace Context.
const (
	traceIDBytes = 16
	spanIDBytes  = 8
)

// attr là một thuộc tính đã viết thành chữ.
type attr struct{ name, value string }

// sharedAttrs là thuộc tính dùng chung của nhiều bản ghi (resource, scope). Viết thành chữ MỘT lần và cắt sẵn tới trần
// của một bản ghi, vì mọi bản ghi đi sau đều đọc lại chúng: một giá trị 4 MiB viết lại hay quét lại cho 10.000 bản ghi
// là hàng chục GB công việc (T-23).
type sharedAttrs struct {
	list []attr
	size int
	// cut là đã bỏ hay cắt một thuộc tính; mọi bản ghi dùng danh sách này đều phải báo.
	cut bool
}

// put thêm một thuộc tính đã thành chữ. Vượt trần số hay byte thì bỏ hay cắt giá trị ở ranh giới ký tự.
func (s *sharedAttrs) put(name, value string) {
	room := maxAttributeBytes - s.size - len(name)
	if len(s.list) >= maxAttributes || room < 0 {
		s.cut = true
		return
	}
	if len(value) > room {
		s.cut = true
		for room > 0 && !utf8.RuneStart(value[room]) {
			room--
		}
		value = strings.Clone(value[:room]) // không giữ sống cả giá trị dài
	}
	s.list, s.size = append(s.list, attr{name: name, value: value}), s.size+len(name)+len(value)
}

// addAll thêm các thuộc tính kvs với tiền tố prefix, dừng khi đủ số.
func (s *sharedAttrs) addAll(prefix string, kvs []*commonpb.KeyValue) {
	for _, kv := range kvs {
		if len(s.list) >= maxAttributes {
			s.cut = true
			return
		}
		s.put(prefix+kv.GetKey(), attrText(kv.GetValue()))
	}
}

// buildOTLP dựng bản ghi của cả lô: mỗi LogRecord một bản. Toàn bộ được dựng ở đây, rồi cấu trúc protobuf thành
// rác; transient là chỗ đã giữ cho nó và được trả lại.
//
// Phần đem băm ra event_id là mã băm của resource và của scope, rồi tới chính bản ghi, cả ba viết lại bằng protobuf
// tất định: cùng một lô tới bằng protobuf hay JSON ra cùng mã (ADR-0036). Băm resource một lần thay vì chép nó vào
// phần băm của từng bản ghi, vì cùng lý do với sharedAttrs.
func buildOTLP(req otlpRequest, hold *publish.Batch, transient int64) (records, *refusal) {
	var items []envelope.Item
	var retained int64
	used := 0 // byte thuộc tính của cả lô
	enc := proto.MarshalOptions{Deterministic: true}
	for _, rl := range req.logs.GetResourceLogs() {
		resource, err := enc.Marshal(rl.GetResource())
		if err != nil {
			return records{}, otlpRefusal(err)
		}
		resourceSum := sha256.Sum256(resource)
		var resources sharedAttrs
		resources.addAll("resource.", rl.GetResource().GetAttributes())
		for _, sl := range rl.GetScopeLogs() {
			scope, err := enc.Marshal(sl.GetScope())
			if err != nil {
				return records{}, otlpRefusal(err)
			}
			scopeSum := sha256.Sum256(scope)
			prefix := append(resourceSum[:len(resourceSum):len(resourceSum)], scopeSum[:]...)
			var named, scoped sharedAttrs
			for _, a := range [...]attr{{"scope.name", sl.GetScope().GetName()}, {"scope.version", sl.GetScope().GetVersion()}} {
				if a.value != "" {
					named.put(a.name, a.value)
				}
			}
			scoped.addAll("scope.attr.", sl.GetScope().GetAttributes())
			for _, rec := range sl.GetLogRecords() {
				if len(items) == maxRecordsPerBatch {
					return records{}, refuse(kindTooManyRecords)
				}
				raw := req.rawIDs[rec]
				id, err := enc.MarshalAppend(slices.Clip(prefix), rec)
				if err != nil {
					return records{}, otlpRefusal(err)
				}
				if raw != [2]string{} {
					id = append(append(append(append(id, 0), raw[0]...), 0), raw[1]...)
				}
				it := envelope.Item{Line: uint64(len(items)), Payload: otlpPayload(rec), ID: id}
				full := used >= maxBatchAttributeBytes // đã hết trần cả lô: khỏi gom phần dùng chung
				shared := [3][]attr{named.list, resources.list, scoped.list}
				if full {
					shared = [3][]attr{}
				}
				attrs := otlpAttributes(rec, raw, &it, shared)
				if named.cut || resources.cut || scoped.cut {
					attrs.cut = true
				}
				switch {
				case full || used+attrs.size > maxBatchAttributeBytes:
					used = maxBatchAttributeBytes // mọi bản ghi sau cũng bỏ, kể cả bản nhỏ
					setProblem(&it, problemBatchLimit)
				default:
					used += attrs.size
					it.Attributes = attrs.m
					retained += attrs.cost()
					if attrs.cut {
						setProblem(&it, problemAttrLimit)
					}
				}
				retained += int64(len(it.Payload) + len(it.ID))
				items = append(items, it)
			}
		}
	}
	if err := hold.Grow(retained); err != nil {
		return records{}, holdRefusal(err)
	}
	hold.Shrink(transient)
	return records{n: len(items), at: func(i int) envelope.Item { return items[i] }}, nil
}

// setProblem ghi lý do vỏ hỏng đầu tiên của bản ghi.
func setProblem(it *envelope.Item, reason string) {
	if it.Problem == "" {
		it.Problem = reason
	}
}

// otlpAttributes gom thuộc tính của một bản ghi và đặt giờ, lý do hỏng lên it. Thứ tự là thứ tự bị cắt: các trường
// nhỏ cố định trước, rồi thuộc tính của chính bản ghi, rồi phần dùng chung.
// shared là scope (tên, phiên bản), resource, rồi thuộc tính của scope.
func otlpAttributes(rec *logspb.LogRecord, raw [2]string, it *envelope.Item, shared [3][]attr) attributes {
	var a attributes
	if s := rec.GetSeverityText(); s != "" {
		a.add("severity_text", s)
	}
	if n := rec.GetSeverityNumber(); n != 0 {
		a.add("severity_number", strconv.Itoa(int(n)))
	}
	for _, id := range [...]struct {
		name    string
		bytes   []byte
		raw     string
		size    int
		problem string
	}{
		{"trace_id", rec.GetTraceId(), raw[0], traceIDBytes, problemTraceID},
		{"span_id", rec.GetSpanId(), raw[1], spanIDBytes, problemSpanID},
	} {
		switch {
		case id.raw != "":
			a.add(id.name, id.raw)
			setProblem(it, id.problem)
		case len(id.bytes) == 0:
		case len(id.bytes) != id.size:
			a.add(id.name, hex.EncodeToString(id.bytes))
			setProblem(it, id.problem)
		case !allZero(id.bytes): // toàn số 0 nghĩa là không có
			a.add(id.name, hex.EncodeToString(id.bytes))
		}
	}
	if s := rec.GetEventName(); s != "" {
		a.add("event_name", s)
	}
	nanos := rec.GetTimeUnixNano()
	if nanos == 0 {
		nanos = rec.GetObservedTimeUnixNano()
	}
	switch {
	case nanos == 0:
	case nanos > math.MaxInt64:
		setProblem(it, problemBadTime)
	default:
		it.Time = time.Unix(0, int64(nanos)).UTC()
	}
	// Scope đứng trước thuộc tính của bản ghi, resource và thuộc tính của scope đứng sau.
	for _, s := range shared[0] {
		a.add(s.name, s.value)
	}
	for _, kv := range rec.GetAttributes() {
		if len(a.m) == maxAttributes {
			a.cut = true
			break
		}
		a.add("attr."+kv.GetKey(), attrText(kv.GetValue()))
	}
	for _, list := range shared[1:] {
		for _, s := range list {
			a.add(s.name, s.value)
		}
	}
	return a
}

// allZero báo mọi byte là 0.
func allZero(b []byte) bool { return len(bytes.Trim(b, "\x00")) == 0 }

// attrText viết giá trị của một thuộc tính thành chữ: chuỗi thì chính nó, khác thì JSON.
func attrText(v *commonpb.AnyValue) string {
	if s, ok := v.GetValue().(*commonpb.AnyValue_StringValue); ok {
		return s.StringValue
	}
	var b bytes.Buffer
	writeAny(&b, v)
	return b.String()
}

// otlpPayload là phần thành bản ghi gốc: body nếu là chuỗi có chữ, JSON của body nếu là giá trị khác, và JSON của cả
// bản ghi khi không có body hay body là chuỗi rỗng (không thì raw_data rỗng).
func otlpPayload(rec *logspb.LogRecord) []byte {
	var b bytes.Buffer
	switch v := rec.GetBody().GetValue().(type) {
	case *commonpb.AnyValue_StringValue:
		if v.StringValue != "" {
			return []byte(v.StringValue)
		}
		writeRecord(&b, rec)
	case nil:
		writeRecord(&b, rec)
	default:
		writeAny(&b, rec.GetBody())
	}
	return b.Bytes()
}

// writeAny viết v thành JSON gọn, giữ thứ tự và mọi khoá của kvlist kể cả khoá trùng. bytes là base64; double không
// biểu diễn được trong JSON thành chuỗi "NaN", "+Inf", "-Inf"; giá trị không đặt là null. Độ sâu đã bị chặn ở
// maxAnyDepth khi giải.
func writeAny(b *bytes.Buffer, v *commonpb.AnyValue) {
	switch v := v.GetValue().(type) {
	case *commonpb.AnyValue_StringValue:
		writeString(b, v.StringValue)
	case *commonpb.AnyValue_BoolValue:
		b.WriteString(strconv.FormatBool(v.BoolValue))
	case *commonpb.AnyValue_IntValue:
		b.WriteString(strconv.FormatInt(v.IntValue, 10))
	case *commonpb.AnyValue_DoubleValue:
		if math.IsNaN(v.DoubleValue) || math.IsInf(v.DoubleValue, 0) {
			writeString(b, strconv.FormatFloat(v.DoubleValue, 'g', -1, 64))
			return
		}
		b.WriteString(strconv.FormatFloat(v.DoubleValue, 'g', -1, 64))
	case *commonpb.AnyValue_BytesValue:
		writeString(b, base64.StdEncoding.EncodeToString(v.BytesValue))
	case *commonpb.AnyValue_ArrayValue:
		b.WriteByte('[')
		for i, e := range v.ArrayValue.GetValues() {
			if i > 0 {
				b.WriteByte(',')
			}
			writeAny(b, e)
		}
		b.WriteByte(']')
	case *commonpb.AnyValue_KvlistValue:
		writeObject(b, v.KvlistValue.GetValues())
	default:
		b.WriteString("null")
	}
}

// writeObject viết một danh sách thuộc tính thành đối tượng JSON theo đúng thứ tự.
func writeObject(b *bytes.Buffer, kvs []*commonpb.KeyValue) {
	b.WriteByte('{')
	for i, kv := range kvs {
		if i > 0 {
			b.WriteByte(',')
		}
		writeString(b, kv.GetKey())
		b.WriteByte(':')
		writeAny(b, kv.GetValue())
	}
	b.WriteByte('}')
}

// writeString viết s thành chuỗi JSON, không thoát < > &: đây là log, người đọc muốn thấy đúng chữ.
func writeString(b *bytes.Buffer, s string) {
	enc := json.NewEncoder(b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s) // chuỗi luôn mã hoá được
	b.Truncate(b.Len() - 1)
}

// writeRecord viết một bản ghi không có body thành JSON theo tên của OTLP/JSON, bỏ trường trống. Không dùng protojson:
// nó viết traceId thành base64 và cố ý đổi khoảng trắng giữa các lần chạy.
func writeRecord(b *bytes.Buffer, rec *logspb.LogRecord) {
	b.WriteByte('{')
	sep := func(name string) {
		if b.Len() > 1 {
			b.WriteByte(',')
		}
		writeString(b, name)
		b.WriteByte(':')
	}
	text := func(name, value string) {
		if value != "" {
			sep(name)
			writeString(b, value)
		}
	}
	number := func(name string, value uint64) {
		if value != 0 {
			sep(name)
			b.WriteString(strconv.FormatUint(value, 10))
		}
	}
	number("timeUnixNano", rec.GetTimeUnixNano())
	number("observedTimeUnixNano", rec.GetObservedTimeUnixNano())
	number("severityNumber", uint64(max(rec.GetSeverityNumber(), 0))) //nolint:gosec // G115: đã chặn số âm
	text("severityText", rec.GetSeverityText())
	text("eventName", rec.GetEventName())
	text("traceId", hex.EncodeToString(rec.GetTraceId()))
	text("spanId", hex.EncodeToString(rec.GetSpanId()))
	number("flags", uint64(rec.GetFlags()))
	if len(rec.GetAttributes()) > 0 {
		sep("attributes")
		writeObject(b, rec.GetAttributes())
	}
	number("droppedAttributesCount", uint64(rec.GetDroppedAttributesCount()))
	b.WriteByte('}')
}
