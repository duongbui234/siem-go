package ingest

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"
	"unicode/utf8"

	"github.com/google/go-cmp/cmp"
	collogspb "go.opentelemetry.io/proto/slim/otlp/collector/logs/v1"
	commonpb "go.opentelemetry.io/proto/slim/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/slim/otlp/logs/v1"
	resourcepb "go.opentelemetry.io/proto/slim/otlp/resource/v1"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/ingest/identity"
	"github.com/duongbui234/siem-go/internal/ingest/publish"
)

// Seam: POST /v1/logs tới cửa HTTP, ra là câu trả lời OTLP và RawRecord giao cho Kafka giả (LLD 10 mục 3.10).

const (
	typeProtobuf = "application/x-protobuf"
	typeJSON     = "application/json"
)

// otlpCall là một lô OTLP đúng kiểu contentType mang token của bastion; header là cặp tên, giá trị thêm vào.
func otlpCall(contentType, body string, header ...string) call {
	h := http.Header{}
	if contentType != "" {
		h.Set("Content-Type", contentType)
	}
	for i := 0; i+1 < len(header); i += 2 {
		h.Set(header[i], header[i+1])
	}
	return call{path: otlpPath, body: body, header: h}
}

// value dựng AnyValue từ một giá trị Go, cho thân mẫu.
func value(v any) *commonpb.AnyValue {
	switch v := v.(type) {
	case nil:
		return &commonpb.AnyValue{}
	case string:
		return &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: v}}
	case bool:
		return &commonpb.AnyValue{Value: &commonpb.AnyValue_BoolValue{BoolValue: v}}
	case int:
		return &commonpb.AnyValue{Value: &commonpb.AnyValue_IntValue{IntValue: int64(v)}}
	case float64:
		return &commonpb.AnyValue{Value: &commonpb.AnyValue_DoubleValue{DoubleValue: v}}
	case []byte:
		return &commonpb.AnyValue{Value: &commonpb.AnyValue_BytesValue{BytesValue: v}}
	case []any:
		a := &commonpb.ArrayValue{}
		for _, e := range v {
			a.Values = append(a.Values, value(e))
		}
		return &commonpb.AnyValue{Value: &commonpb.AnyValue_ArrayValue{ArrayValue: a}}
	case []*commonpb.KeyValue:
		return &commonpb.AnyValue{Value: &commonpb.AnyValue_KvlistValue{KvlistValue: &commonpb.KeyValueList{Values: v}}}
	default:
		panic("kiểu lạ trong bài thử")
	}
}

// kv dựng một thuộc tính.
func kv(key string, v any) *commonpb.KeyValue { return &commonpb.KeyValue{Key: key, Value: value(v)} }

// wire mã hoá một lô thành protobuf.
func wire(t testing.TB, req proto.Message) string {
	t.Helper()
	b, err := proto.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// request bọc records trong một resource và một scope.
func request(resource []*commonpb.KeyValue, records ...*logspb.LogRecord) *collogspb.ExportLogsServiceRequest {
	return &collogspb.ExportLogsServiceRequest{ResourceLogs: []*logspb.ResourceLogs{{
		Resource: &resourcepb.Resource{Attributes: resource},
		ScopeLogs: []*logspb.ScopeLogs{{
			Scope:      &commonpb.InstrumentationScope{Name: "filelog", Version: "0.1"},
			LogRecords: records,
		}},
	}}}
}

const (
	sampleTrace = "5b8efff798038103d269b633813fc60c"
	sampleSpan  = "eee19b7ec3c1b174"
)

// sample là lô mẫu của các bài: một dòng sshd đủ trường, một bản ghi có body là đối tượng, một bản không có body.
func sample(t testing.TB) *collogspb.ExportLogsServiceRequest {
	t.Helper()
	trace, err := hex.DecodeString(sampleTrace)
	if err != nil {
		t.Fatal(err)
	}
	span, err := hex.DecodeString(sampleSpan)
	if err != nil {
		t.Fatal(err)
	}
	return request([]*commonpb.KeyValue{kv("service.name", "sshd"), kv("host.name", "bastion")},
		&logspb.LogRecord{
			TimeUnixNano: 1798513200500000000, ObservedTimeUnixNano: 1798513201000000000,
			SeverityNumber: logspb.SeverityNumber_SEVERITY_NUMBER_INFO, SeverityText: "INFO",
			Body:       value("Failed password for root from 45.9.1.2 port 4022 ssh2"),
			Attributes: []*commonpb.KeyValue{kv("log.file.path", "/var/log/auth.log")},
			TraceId:    trace, SpanId: span,
		},
		&logspb.LogRecord{
			ObservedTimeUnixNano: 1798513202000000000,
			Body: value([]*commonpb.KeyValue{
				kv("message", "hai <&>"),
				kv("n", []any{1, 2.5, true, []byte{1, 2}, nil}),
			}),
		},
		&logspb.LogRecord{Body: value(nil), Attributes: []*commonpb.KeyValue{kv("k", 7), kv("nested", []*commonpb.KeyValue{kv("a", "b")})}},
	)
}

// sampleJSON là đúng lô của sample viết theo OTLP/JSON: traceId hex, số 64 bit dạng chuỗi hay số, enum là số.
const sampleJSON = `{"resourceLogs":[{
  "resource":{"attributes":[{"key":"service.name","value":{"stringValue":"sshd"}},{"key":"host.name","value":{"stringValue":"bastion"}}]},
  "scopeLogs":[{"scope":{"name":"filelog","version":"0.1"},"logRecords":[
    {"timeUnixNano":"1798513200500000000","observedTimeUnixNano":1798513201000000000,"severityNumber":9,"severityText":"INFO",
     "body":{"stringValue":"Failed password for root from 45.9.1.2 port 4022 ssh2"},
     "attributes":[{"key":"log.file.path","value":{"stringValue":"/var/log/auth.log"}}],
     "traceId":"5B8EFFF798038103D269B633813FC60C","spanId":"eee19b7ec3c1b174","unknownField":{"x":1}},
    {"observedTimeUnixNano":"1798513202000000000","body":{"kvlistValue":{"values":[
      {"key":"message","value":{"stringValue":"hai <&>"}},
      {"key":"n","value":{"arrayValue":{"values":[{"intValue":"1"},{"doubleValue":2.5},{"boolValue":true},{"bytesValue":"AQI="},{}]}}}]}}},
    {"attributes":[{"key":"k","value":{"intValue":7}},{"key":"nested","value":{"kvlistValue":{"values":[{"key":"a","value":{"stringValue":"b"}}]}}}],"body":{}}
  ]}]}]}`

// otlpRecord là phần của một RawRecord mà các bài OTLP so.
type otlpRecord struct {
	Payload    string
	Attributes map[string]string
	Time       string // RFC 3339 của envelope_time, rỗng là vắng mặt
	Problem    string
}

// otlpRecords đổi bản ghi đã giao thành otlpRecord và kiểm các trường danh tính mà phần vỏ không được đụng tới.
func otlpRecords(t *testing.T, recs []*ingestv1.RawRecord) []otlpRecord {
	t.Helper()
	out := make([]otlpRecord, len(recs))
	for i, rec := range recs {
		if rec.GetSourceId() != "bastion" || rec.GetChannel() != ingestv1.Channel_CHANNEL_OTLP_HTTP ||
			rec.GetSourceAuth() != ingestv1.SourceAuth_SOURCE_AUTH_TOKEN || rec.GetRecordIndex() != uint64(i) { //nolint:gosec // G115: chỉ số nhỏ
			t.Errorf("bản ghi %d: nguồn %q, kênh %v, auth %v, số %d", i, rec.GetSourceId(), rec.GetChannel(),
				rec.GetSourceAuth(), rec.GetRecordIndex())
		}
		out[i] = otlpRecord{Payload: string(rec.GetPayload()), Attributes: rec.GetAttributes(), Problem: rec.GetEnvelopeError()}
		if rec.GetEnvelopeTime() != nil {
			out[i].Time = rec.GetEnvelopeTime().AsTime().Format(time.RFC3339Nano)
		}
	}
	return out
}

// eventIDs là event_id của từng bản ghi.
func eventIDs(recs []*ingestv1.RawRecord) []string {
	out := make([]string, len(recs))
	for i, rec := range recs {
		out[i] = hex.EncodeToString(rec.GetEventId())
	}
	return out
}

// accept gửi body kiểu contentType với mã lô o-1, đòi 200, và trả bản ghi đã giao.
func accept(t *testing.T, contentType, body string) []*ingestv1.RawRecord {
	t.Helper()
	d := newDoor(t, publish.Limits{})
	d.kafka.auto = true
	w := d.do(t.Context(), otlpCall(contentType, body, "Idempotency-Key", "o-1"))
	expectOTLP(t, w, contentType, http.StatusOK)
	if held := d.pub.Held(); held != 0 {
		t.Errorf("còn giữ %d byte", held)
	}
	return d.kafka.sent(t)
}

// expectOTLP kiểm mã, kiểu nội dung và hình dạng thân: 200 là ExportLogsServiceResponse rỗng, lỗi là google.rpc.Status
// cùng kiểu với yêu cầu. Trả mã gRPC của Status. Mọi 503 phải kèm Retry-After.
func expectOTLP(t *testing.T, w *httptest.ResponseRecorder, contentType string, status int) (code int, message string) {
	t.Helper()
	if w.Code != status {
		t.Fatalf("mã %d %q, muốn %d", w.Code, w.Body.String(), status)
	}
	want := typeJSON
	if contentType == typeProtobuf {
		want = typeProtobuf
	}
	if ct := w.Header().Get("Content-Type"); ct != want {
		t.Errorf("Content-Type = %q, muốn %q", ct, want)
	}
	if status == http.StatusServiceUnavailable && w.Header().Get("Retry-After") == "" {
		t.Error("503 không kèm Retry-After")
	}
	body := w.Body.Bytes()
	if status == http.StatusOK {
		// Rỗng theo nghĩa của từng cách mã hoá: không đặt partial_success.
		if want == typeProtobuf && len(body) != 0 || want == typeJSON && strings.TrimSpace(string(body)) != "{}" {
			t.Errorf("thân 200 = %q, muốn phản hồi rỗng", body)
		}
		return 0, ""
	}
	if want == typeJSON {
		var s struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		}
		if err := json.Unmarshal(body, &s); err != nil {
			t.Fatalf("thân %q: %v", body, err)
		}
		code, message = s.Code, s.Message
	} else {
		for len(body) > 0 {
			num, typ, n := protowire.ConsumeTag(body)
			if n < 0 {
				t.Fatalf("thân không phải protobuf: %q", w.Body.String())
			}
			body = body[n:]
			switch {
			case num == 1 && typ == protowire.VarintType:
				v, n := protowire.ConsumeVarint(body)
				code, body = int(v), body[n:] //nolint:gosec // G115: mã gRPC nhỏ
			case num == 2 && typ == protowire.BytesType:
				v, n := protowire.ConsumeString(body)
				message, body = v, body[n:]
			default:
				t.Fatalf("trường lạ %d trong Status", num)
			}
		}
	}
	if code == 0 || message == "" {
		t.Errorf("Status code %d message %q", code, message)
	}
	return code, message
}

// Mỗi LogRecord thành một bản ghi: payload là body (chuỗi thì chính nó, khác thì JSON giữ thứ tự và khoá, không có thì
// JSON của bản ghi); resource, scope, thuộc tính, mức và mã vết vào attributes; giờ từ timeUnixNano rồi
// observedTimeUnixNano (LLD 10 mục 3.10).
func TestOTLP_Records(t *testing.T) {
	t.Parallel()
	shared := map[string]string{"scope.name": "filelog", "scope.version": "0.1", "resource.service.name": "sshd", "resource.host.name": "bastion"}
	with := func(extra map[string]string) map[string]string {
		maps.Copy(extra, shared)
		return extra
	}
	want := []otlpRecord{
		{
			Payload: "Failed password for root from 45.9.1.2 port 4022 ssh2", Time: "2026-12-29T03:00:00.5Z",
			Attributes: with(map[string]string{
				"severity_text": "INFO", "severity_number": "9", "trace_id": sampleTrace, "span_id": sampleSpan,
				"attr.log.file.path": "/var/log/auth.log",
			}),
		},
		{Payload: `{"message":"hai <&>","n":[1,2.5,true,"AQI=",null]}`, Time: "2026-12-29T03:00:02Z", Attributes: with(map[string]string{})},
		{
			Payload:    `{"attributes":{"k":7,"nested":{"a":"b"}}}`,
			Attributes: with(map[string]string{"attr.k": "7", "attr.nested": `{"a":"b"}`}),
		},
	}
	got := otlpRecords(t, accept(t, typeProtobuf, wire(t, sample(t))))
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("bản ghi (-muốn +nhận):\n%s", diff)
	}
}

// Cùng một lô gửi bằng protobuf hay JSON cho cùng bản ghi và cùng event_id, vì mã băm tính trên bản ghi đã xếp lại
// (ADR-0036); gửi lại cùng mã lô thì mã không đổi, còn đổi resource thì mã đổi.
func TestOTLP_JSONEqualsProtobuf(t *testing.T) {
	t.Parallel()
	pb := accept(t, typeProtobuf, wire(t, sample(t)))
	js := accept(t, typeJSON+"; charset=utf-8", sampleJSON)
	if diff := cmp.Diff(otlpRecords(t, pb), otlpRecords(t, js)); diff != "" {
		t.Errorf("bản ghi (-protobuf +json):\n%s", diff)
	}
	if diff := cmp.Diff(eventIDs(pb), eventIDs(js)); diff != "" {
		t.Errorf("event_id (-protobuf +json):\n%s", diff)
	}
	ids := eventIDs(pb)
	if ids[0] == ids[1] || ids[1] == ids[2] {
		t.Error("hai bản ghi khác nhau cùng event_id")
	}
	other := sample(t)
	other.ResourceLogs[0].Resource.Attributes[1] = kv("host.name", "web-9")
	for i, id := range eventIDs(accept(t, typeProtobuf, wire(t, other))) {
		if id == ids[i] {
			t.Errorf("bản ghi %d: đổi resource mà event_id không đổi", i)
		}
	}
}

// Bộ gửi của Collector bật gzip sẵn: lô nén đi cùng đường, cùng kết quả.
func TestOTLP_Gzip(t *testing.T) {
	t.Parallel()
	d := newDoor(t, publish.Limits{})
	d.kafka.auto = true
	body := string(gzipped(t, []byte(wire(t, sample(t)))))
	w := d.do(t.Context(), otlpCall(typeProtobuf, body, "Content-Encoding", "gzip", "Idempotency-Key", "o-1"))
	expectOTLP(t, w, typeProtobuf, http.StatusOK)
	if diff := cmp.Diff(eventIDs(accept(t, typeProtobuf, wire(t, sample(t)))), eventIDs(d.kafka.sent(t))); diff != "" {
		t.Errorf("event_id (-không nén +nén):\n%s", diff)
	}
}

// traceId hay spanId sai độ dài, hay không phải hex, không làm mất bản ghi: giữ, giữ cả giá trị đã gửi trong thuộc
// tính, và gắn envelope_error (INV-04). Toàn số 0 nghĩa là không có mã vết.
func TestOTLP_BadIDs_INV04(t *testing.T) {
	t.Parallel()
	record := func(fields string) string {
		return `{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"body":{"stringValue":"x"},` + fields + `}]}]}]}`
	}
	tests := []struct {
		name    string
		fields  string
		attrs   map[string]string
		problem string
	}{
		{name: "traceId ngắn", fields: `"traceId":"abcd"`, attrs: map[string]string{"trace_id": "abcd"}, problem: "invalid trace id"},
		{name: "traceId không phải hex", fields: `"traceId":"xyz!"`, attrs: map[string]string{"trace_id": "xyz!"}, problem: "invalid trace id"},
		{name: "traceId viết base64", fields: `"traceId":"W47/95gDgQPSabYzgT/GDA=="`, attrs: map[string]string{"trace_id": "W47/95gDgQPSabYzgT/GDA=="}, problem: "invalid trace id"},
		{name: "spanId dài", fields: `"spanId":"` + sampleTrace + `"`, attrs: map[string]string{"span_id": sampleTrace}, problem: "invalid span id"},
		{name: "toàn số 0", fields: `"traceId":"00000000000000000000000000000000","spanId":"0000000000000000"`},
		{name: "rỗng", fields: `"traceId":"","spanId":""`},
		{name: "giờ quá xa", fields: `"timeUnixNano":"18446744073709551615"`, problem: "invalid time"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := otlpRecords(t, accept(t, typeJSON, record(tt.fields)))
			want := []otlpRecord{{Payload: "x", Attributes: tt.attrs, Problem: tt.problem}}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("bản ghi (-muốn +nhận):\n%s", diff)
			}
		})
	}
}

// Body là chuỗi rỗng thì bản ghi gốc là JSON của cả bản ghi, như khi không có body: nếu không thì raw_data rỗng.
func TestOTLP_EmptyBody_INV04(t *testing.T) {
	t.Parallel()
	req := request(nil, &logspb.LogRecord{Body: value(""), Attributes: []*commonpb.KeyValue{kv("event", "login")}})
	got := otlpRecords(t, accept(t, typeProtobuf, wire(t, req)))
	if want := `{"attributes":{"event":"login"}}`; got[0].Payload != want {
		t.Errorf("payload %q, muốn %q", got[0].Payload, want)
	}
}

// Thuộc tính tên gì cũng chỉ là chữ trong attributes: nguồn, kênh và cách xác thực vẫn theo token (INV-03, T-01).
func TestOTLP_AttributesDoNotChooseSource_INV03_T01(t *testing.T) {
	t.Parallel()
	req := request([]*commonpb.KeyValue{kv("source_id", "web-01"), kv("siem.source_id", "web-01")},
		&logspb.LogRecord{Body: value("x"), Attributes: []*commonpb.KeyValue{kv("source_id", "web-01")}})
	got := otlpRecords(t, accept(t, typeProtobuf, wire(t, req)))
	want := map[string]string{
		"resource.source_id": "web-01", "resource.siem.source_id": "web-01", "attr.source_id": "web-01",
		"scope.name": "filelog", "scope.version": "0.1",
	}
	if diff := cmp.Diff(want, got[0].Attributes); diff != "" {
		t.Errorf("attributes (-muốn +nhận):\n%s", diff)
	}
}

// Mỗi bản ghi tối đa 256 thuộc tính và 64 KiB, cả lô tối đa 32 MiB; quá thì cắt và gắn envelope_error, không mất bản
// ghi (T-65). resource dùng chung nên nhân theo số bản ghi: đó là thứ trần cả lô chặn.
func TestOTLP_AttributeLimits_T65(t *testing.T) {
	t.Parallel()
	var many []*commonpb.KeyValue
	for i := range 300 {
		many = append(many, kv("k"+strconv.Itoa(i), "v"))
	}
	got := otlpRecords(t, accept(t, typeProtobuf, wire(t, request(nil, &logspb.LogRecord{Body: value("x"), Attributes: many}))))
	if n := len(got[0].Attributes); n != maxAttributes || got[0].Problem != problemAttrLimit {
		t.Errorf("%d thuộc tính, problem %q; muốn %d, %q", n, got[0].Problem, maxAttributes, problemAttrLimit)
	}

	records := make([]*logspb.LogRecord, 2000)
	for i := range records {
		records[i] = &logspb.LogRecord{Body: value("x")}
	}
	got = otlpRecords(t, accept(t, typeProtobuf, wire(t, request([]*commonpb.KeyValue{kv("big", strings.Repeat("r", 32<<10))}, records...))))
	total, bare := 0, 0
	for _, r := range got {
		for k, v := range r.Attributes {
			total += len(k) + len(v)
		}
		if len(r.Attributes) == 0 {
			bare++
			if r.Problem != problemBatchLimit {
				t.Fatalf("bản ghi không còn thuộc tính mà problem %q", r.Problem)
			}
		}
	}
	if len(got) != 2000 || total > maxBatchAttributeBytes || bare == 0 {
		t.Errorf("%d bản ghi, %d byte thuộc tính, %d bản bị bỏ thuộc tính", len(got), total, bare)
	}
}

// nested là một AnyValue lồng depth tầng mảng.
func nested(depth int) *commonpb.AnyValue {
	v := value("x")
	for range depth - 1 {
		v = &commonpb.AnyValue{Value: &commonpb.AnyValue_ArrayValue{ArrayValue: &commonpb.ArrayValue{Values: []*commonpb.AnyValue{v}}}}
	}
	return v
}

// nestedJSON là cùng thứ ấy viết theo OTLP/JSON.
func nestedJSON(depth int) string {
	v := `{"stringValue":"x"}`
	for range depth - 1 {
		v = `{"arrayValue":{"values":[` + v + `]}}`
	}
	return `{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"body":` + v + `}]}]}]}`
}

// Bảng mã của cửa OTLP: mọi từ chối là Status cùng kiểu với yêu cầu, và không bản ghi nào vào Kafka (LLD 10 mục 3.10).
func TestOTLP_ResponseCodes(t *testing.T) {
	t.Parallel()
	ok := func() string { return wire(t, request(nil, &logspb.LogRecord{Body: value("x")})) }
	manyRecords := func() string {
		records := make([]*logspb.LogRecord, maxRecordsPerBatch+1)
		for i := range records {
			records[i] = &logspb.LogRecord{}
		}
		return wire(t, request(nil, records...))
	}
	manyValues := func() string {
		kvs := make([]*commonpb.KeyValue, maxOTLPValues+1)
		for i := range kvs {
			kvs[i] = &commonpb.KeyValue{}
		}
		return wire(t, request(nil, &logspb.LogRecord{Attributes: kvs}))
	}
	record := func(fields string) string {
		return `{"resourceLogs":[{"scopeLogs":[{"logRecords":[{` + fields + `}]}]}]}`
	}
	tests := []struct {
		name   string
		call   call
		status int
		grpc   int
		sent   int
	}{
		{name: "protobuf", call: otlpCall(typeProtobuf, ok()), status: 200, sent: 1},
		{name: "protobuf rỗng", call: otlpCall(typeProtobuf, ""), status: 200},
		{name: "json rỗng ruột", call: otlpCall(typeJSON, "{}"), status: 200},
		{name: "lồng 100 tầng protobuf", call: otlpCall(typeProtobuf, wire(t, request(nil, &logspb.LogRecord{Body: nested(maxAnyDepth)}))), status: 200, sent: 1},
		{name: "lồng 100 tầng json", call: otlpCall(typeJSON, nestedJSON(maxAnyDepth)), status: 200, sent: 1},
		{name: "lồng 101 tầng protobuf", call: otlpCall(typeProtobuf, wire(t, request(nil, &logspb.LogRecord{Body: nested(maxAnyDepth + 1)}))), status: 400, grpc: 3},
		{name: "lồng 101 tầng json", call: otlpCall(typeJSON, nestedJSON(maxAnyDepth+1)), status: 400, grpc: 3},
		{name: "json lồng rất sâu", call: otlpCall(typeJSON, strings.Repeat("[", 1_000_000)), status: 400, grpc: 3},
		{name: "kiểu lạ", call: otlpCall("text/plain", ok()), status: 415, grpc: 3},
		{name: "không kiểu", call: otlpCall("", ok()), status: 415, grpc: 3},
		{name: "protobuf hỏng", call: otlpCall(typeProtobuf, "\x0a\xff\xff"), status: 400, grpc: 3},
		{name: "protobuf không phải UTF-8", call: otlpCall(typeProtobuf, "\x0a\x09\x12\x07\x12\x05\x1a\x03\xff\xfe\xfd"), status: 400, grpc: 3},
		{name: "json hỏng", call: otlpCall(typeJSON, `{"resourceLogs":[`), status: 400, grpc: 3},
		{name: "json thân rỗng", call: otlpCall(typeJSON, ""), status: 400, grpc: 3},
		{name: "json không phải đối tượng", call: otlpCall(typeJSON, `[]`), status: 400, grpc: 3},
		{name: "json null", call: otlpCall(typeJSON, `null`), status: 400, grpc: 3},
		{name: "rác sau đối tượng", call: otlpCall(typeJSON, `{}}`), status: 400, grpc: 3},
		{name: "intValue không phải số", call: otlpCall(typeJSON, record(`"body":{"intValue":"abc"}`)), status: 400, grpc: 3},
		{name: "enum viết tên", call: otlpCall(typeJSON, record(`"severityNumber":"SEVERITY_NUMBER_INFO"`)), status: 400, grpc: 3},
		{name: "hai giá trị một chỗ", call: otlpCall(typeJSON, record(`"body":{"stringValue":"a","intValue":1}`)), status: 400, grpc: 3},
		{name: "phần tử null", call: otlpCall(typeJSON, `{"resourceLogs":[null]}`), status: 400, grpc: 3},
		{name: "bytes không phải base64", call: otlpCall(typeJSON, record(`"body":{"bytesValue":"!!"}`)), status: 400, grpc: 3},
		{name: "quá 10.000 bản ghi", call: otlpCall(typeProtobuf, manyRecords()), status: 413, grpc: 8},
		{name: "quá trần số giá trị", call: otlpCall(typeProtobuf, manyValues()), status: 413, grpc: 8},
		{name: "quá trần số đối tượng json", call: otlpCall(typeJSON, record(`"attributes":[`+strings.Repeat("{},", maxOTLPValues)+`{}]`)), status: 413, grpc: 8},
		{name: "quá 4 MiB", call: otlpCall(typeProtobuf, strings.Repeat("a", maxBodyBytes+1)), status: 413, grpc: 8},
		{name: "gzip hỏng", call: otlpCall(typeProtobuf, "không phải gzip", "Content-Encoding", "gzip"), status: 400, grpc: 3},
		{name: "br", call: otlpCall(typeProtobuf, ok(), "Content-Encoding", "br"), status: 415, grpc: 3},
		{name: "mã lô sai", call: otlpCall(typeProtobuf, ok(), "Idempotency-Key", ""), status: 400, grpc: 3},
		{name: "thiếu token", call: call{path: otlpPath, auth: []string{}, header: http.Header{"Content-Type": {typeProtobuf}}}, status: 401, grpc: 16},
		{name: "token không phải của siem-go", call: call{path: otlpPath, auth: []string{"Bearer abc"}, header: http.Header{"Content-Type": {typeJSON}}}, status: 401, grpc: 16},
		{name: "token lạ", call: call{path: otlpPath, auth: []string{"Bearer sgo_la"}, header: http.Header{"Content-Type": {typeProtobuf}}}, status: 401, grpc: 16},
		{name: "GET", call: call{method: http.MethodGet, path: otlpPath, header: http.Header{"Content-Type": {typeJSON}}}, status: 405, grpc: 12},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := newDoor(t, publish.Limits{})
			d.kafka.auto = true
			w := d.do(t.Context(), tt.call)
			code, _ := expectOTLP(t, w, tt.call.header.Get("Content-Type"), tt.status)
			if code != tt.grpc {
				t.Errorf("mã gRPC %d, muốn %d", code, tt.grpc)
			}
			if n := len(d.kafka.sent(t)); n != tt.sent {
				t.Errorf("%d bản ghi, muốn %d", n, tt.sent)
			}
			if held := d.pub.Held(); held != 0 {
				t.Errorf("còn giữ %d byte", held)
			}
			if closed := w.Header().Get("Connection") == "close"; closed != (tt.status == 401) {
				t.Errorf("Connection: close = %v ở mã %d", closed, tt.status)
			}
		})
	}
}

// Lỗi phía siem-go luôn là 503 kèm Retry-After, không 500, 401 hay 403: exporter otlphttp của Collector chỉ gửi lại
// khi gặp 429, 502, 503, 504 và bỏ lô ở mọi mã khác (ca nano số 4).
func TestOTLP_OursIs503_Nano4(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		setup func(*testing.T, *door)
		token string
	}{
		{name: "chưa có bản chụp", setup: func(_ *testing.T, d *door) { d.dir.set(bastionToken, "", identity.Unsure) }},
		{name: "bản chụp cũ, token lạ", token: "sgo_moi", setup: func(_ *testing.T, d *door) { d.dir.set("sgo_moi", "", identity.Unsure) }},
		{name: "hàng đợi đóng", setup: func(_ *testing.T, d *door) { d.queue.set("queue is full") }},
		{name: "tiến trình hết chỗ", setup: func(t *testing.T, d *door) { hogSource(t, d, "web-01", publish.DefaultTotalQueueBytes) }},
		{name: "nguồn quá nhanh", setup: func(t *testing.T, d *door) { hogSource(t, d, "bastion", publish.DefaultSourceQueueBytes) }},
		{name: "producer từ chối", setup: func(_ *testing.T, d *door) { d.kafka.reject = errRejected }},
		{name: "đang tắt", setup: func(_ *testing.T, d *door) { d.shutdown(); d.kafka.reject = errRejected }},
	}
	for _, tt := range tests {
		for _, contentType := range []string{typeProtobuf, typeJSON} {
			t.Run(tt.name+" "+contentType, func(t *testing.T) {
				t.Parallel()
				d := newDoor(t, publish.Limits{})
				tt.setup(t, d)
				c := otlpCall(contentType, sampleJSON)
				if contentType == typeProtobuf {
					c.body = wire(t, sample(t))
				}
				if tt.token != "" {
					c.auth = []string{"Bearer " + tt.token}
				}
				code, _ := expectOTLP(t, d.do(t.Context(), c), contentType, http.StatusServiceUnavailable)
				if code != 14 {
					t.Errorf("mã gRPC %d, muốn 14", code)
				}
			})
		}
	}
}

// 200 chỉ sau khi Kafka xác nhận cả lô (INV-01).
func TestOTLP_Kafka_INV01(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d := newDoor(t, publish.Limits{})
		defer d.kafka.drain()
		done := d.start(t.Context(), otlpCall(typeProtobuf, wire(t, sample(t))))
		synctest.Wait()
		d.kafka.answer(t, 2, nil)
		synctest.Wait()
		select {
		case w := <-done:
			t.Fatalf("trả lời %d khi còn một bản chưa xác nhận", w.Code)
		default:
		}
		d.kafka.answer(t, 1, nil)
		expectOTLP(t, <-done, typeProtobuf, http.StatusOK)

		slow := d.start(t.Context(), otlpCall(typeJSON, sampleJSON))
		time.Sleep(ackTimeout + time.Second)
		expectOTLP(t, <-slow, typeJSON, http.StatusServiceUnavailable)
	})
}

// Token và nội dung bản ghi không bao giờ vào log của siem-go, ở đường nhận cũng như đường từ chối (T-11).
func TestOTLP_LogsNoSecrets_T11(t *testing.T) {
	t.Parallel()
	d := newDoor(t, publish.Limits{})
	d.kafka.auto = true
	for _, c := range []call{
		otlpCall(typeProtobuf, wire(t, sample(t))),
		otlpCall(typeJSON, `{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"body":{"intValue":"Failed password for root"}}]}]}]}`),
		otlpCall(typeJSON, `{"Failed password`),
		{path: otlpPath, auth: []string{"Bearer " + webToken + "x"}, body: sampleJSON},
	} {
		d.do(t.Context(), c)
	}
	logs := d.logs.String()
	for _, secret := range []string{bastionToken, webToken, "Failed password", "bastion-token"} {
		if strings.Contains(logs, secret) {
			t.Errorf("log chứa %q", secret)
		}
	}
}

// Thân nhỏ mà nở ra hàng triệu giá trị bị từ chối TRƯỚC khi giải thành cấu trúc: protobuf rỗng chỉ tốn 2 byte trên
// dây mà gần 100 byte trong bộ nhớ (T-23).
func TestOTLP_ValueBomb_T23(t *testing.T) {
	d := newDoor(t, publish.Limits{})
	d.kafka.auto = true // nếu lọt qua thì bài báo 200 ngay, không chờ hết hạn Kafka
	// 2 triệu KeyValue rỗng trong 4 MiB.
	attrs := strings.Repeat("\x32\x00", (maxBodyBytes-64)/2)
	record := protowire.AppendString(protowire.AppendTag(nil, 2, protowire.BytesType), attrs)
	scope := protowire.AppendString(protowire.AppendTag(nil, 2, protowire.BytesType), string(record))
	body := string(protowire.AppendString(protowire.AppendTag(nil, 1, protowire.BytesType), string(scope)))
	if len(body) > maxBodyBytes {
		t.Fatalf("thân %d byte", len(body))
	}
	c := otlpCall(typeProtobuf, body)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	w := d.do(t.Context(), c)
	runtime.ReadMemStats(&after)
	expectOTLP(t, w, typeProtobuf, http.StatusRequestEntityTooLarge)
	if used := (after.TotalAlloc - before.TotalAlloc) >> 20; used > 32 {
		t.Errorf("cấp phát %d MiB để từ chối, muốn dưới 32", used)
	}
}

// Phần dùng chung (resource, scope) được viết thành chữ một lần rồi cắt sẵn, dù có bao nhiêu scope và bản ghi đi sau:
// viết lại cho từng scope thì một thân 2 MiB thành hàng GB công việc (T-23).
func TestOTLP_SharedValuesRenderedOnce_T23(t *testing.T) {
	big := make([]byte, 1<<20)
	one := func() *logspb.ScopeLogs {
		return &logspb.ScopeLogs{LogRecords: []*logspb.LogRecord{{Body: value("x")}}}
	}
	resource := &logspb.ResourceLogs{Resource: &resourcepb.Resource{Attributes: []*commonpb.KeyValue{kv("big", big)}}}
	for range 500 {
		resource.ScopeLogs = append(resource.ScopeLogs, one())
	}
	named := &logspb.ResourceLogs{ScopeLogs: []*logspb.ScopeLogs{{Scope: &commonpb.InstrumentationScope{Name: strings.Repeat("n", 1<<20)}}}}
	for range 500 {
		named.ScopeLogs[0].LogRecords = append(named.ScopeLogs[0].LogRecords, &logspb.LogRecord{Body: value("x")})
	}
	d := newDoor(t, publish.Limits{})
	d.kafka.auto = true
	c := otlpCall(typeProtobuf, wire(t, &collogspb.ExportLogsServiceRequest{ResourceLogs: []*logspb.ResourceLogs{resource, named}}))
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	w := d.do(t.Context(), c)
	runtime.ReadMemStats(&after)
	expectOTLP(t, w, typeProtobuf, http.StatusOK)
	// Cả lô giao khoảng 32 MiB thuộc tính, được mã hoá một lần nữa khi giao; phần còn lại là thân 3 MiB.
	if used := (after.TotalAlloc - before.TotalAlloc) >> 20; used > 250 {
		t.Errorf("cấp phát %d MiB cho một thân %d MiB, muốn dưới 250", used, len(c.body)>>20)
	}
	for i, r := range otlpRecords(t, d.kafka.sent(t)) {
		for k, v := range r.Attributes {
			if len(k)+len(v) > maxAttributeBytes {
				t.Fatalf("bản ghi %d: thuộc tính %d byte", i, len(k)+len(v))
			}
		}
		if r.Problem == "" {
			t.Fatalf("bản ghi %d bị cắt mà không báo", i)
		}
	}
}

// Binary không kéo gRPC: kiểu OTLP lấy từ bản slim, và thư viện này không được thành lối cho gRPC vào (LLD 10 mục 3.10).
func TestOTLP_NoGRPCInBinary(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "go", "list", "-deps", "../../cmd/...").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	deps := strings.Fields(string(out))
	if len(deps) < 100 {
		t.Fatalf("danh sách phụ thuộc chỉ có %d gói", len(deps))
	}
	found := false
	for _, pkg := range deps {
		if strings.HasPrefix(pkg, "google.golang.org/grpc") {
			t.Errorf("binary kéo %s", pkg)
		}
		found = found || pkg == "go.opentelemetry.io/proto/slim/otlp/collector/logs/v1"
	}
	if !found {
		t.Error("binary không kéo kiểu OTLP: bài đang đọc nhầm danh sách")
	}
}

// checkOTLP là phần chung của hai hàm fuzz: cửa không panic, chỉ trả mã trong bảng, không giữ lại byte nào, và mỗi
// bản ghi đã giao thì đúng nguồn, mã hoá được, trong trần thuộc tính (T-65).
func checkOTLP(t *testing.T, contentType string, body []byte) {
	t.Helper()
	d := newDoor(t, publish.Limits{})
	d.kafka.auto = true
	w := d.do(t.Context(), otlpCall(contentType, string(body)))
	switch w.Code {
	case http.StatusOK, http.StatusBadRequest, http.StatusRequestEntityTooLarge:
		expectOTLP(t, w, contentType, w.Code)
	default:
		t.Fatalf("mã %d %q", w.Code, w.Body.String())
	}
	recs := d.kafka.sent(t)
	if len(recs) > maxRecordsPerBatch || w.Code != http.StatusOK && len(recs) != 0 {
		t.Fatalf("mã %d mà giao %d bản ghi", w.Code, len(recs))
	}
	for _, rec := range recs {
		size := 0
		for k, v := range rec.GetAttributes() {
			size += len(k) + len(v)
			if !utf8.ValidString(k) || !utf8.ValidString(v) {
				t.Fatal("thuộc tính không phải UTF-8")
			}
		}
		if rec.GetSourceId() != "bastion" || len(rec.GetAttributes()) > maxAttributes || size > maxAttributeBytes {
			t.Fatalf("nguồn %q, %d thuộc tính, %d byte", rec.GetSourceId(), len(rec.GetAttributes()), size)
		}
	}
	if held := d.pub.Held(); held != 0 {
		t.Fatalf("còn giữ %d byte", held)
	}
}

// FuzzOTLPJSON: mọi thân JSON đều được trả lời trong bảng mã.
func FuzzOTLPJSON(f *testing.F) {
	for _, body := range []string{
		sampleJSON, "{}", `{"resourceLogs":[{}]}`, nestedJSON(3),
		`{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"timeUnixNano":"-1","traceId":"zz","body":{"doubleValue":"NaN"}}]}]}]}`,
		`{"resourceLogs":[{"resource":{"attributes":[{"key":"\ud800","value":{}}],"entityRefs":[{"idKeys":["a",null]}]}}]}`,
		`{"a":"}{[["}`, `{"resourceLogs":null}`, "{\"resourceLogs\":[{\"schemaUrl\":\"\xff\"}]}",
	} {
		f.Add([]byte(body))
	}
	f.Fuzz(func(t *testing.T, body []byte) { checkOTLP(t, typeJSON, body) })
}

// FuzzOTLPProtobuf: cùng điều đó cho thân protobuf, gồm bước đếm trước khi giải.
func FuzzOTLPProtobuf(f *testing.F) {
	f.Add([]byte(wire(f, sample(f))))
	f.Add([]byte(wire(f, request(nil, &logspb.LogRecord{Body: nested(5), TraceId: []byte{1}}))))
	f.Add([]byte("\x0a\x02\x12\x00"))
	f.Add([]byte("\x0b\x0c"))
	f.Fuzz(func(t *testing.T, body []byte) { checkOTLP(t, typeProtobuf, body) })
}

// BenchmarkIngestOTLP đo cả đường của một lô qua cửa OTLP: xác thực, giải, dựng bản ghi, giao cho Kafka giả trả lời
// ngay. Mỗi bản ghi mang resource và thuộc tính như Collector đọc tệp gửi.
func BenchmarkIngestOTLP(b *testing.B) {
	line := "<86>1 2026-12-24T09:00:00.000000Z bastion sshd 2211 - - Failed password for root from 45.9.1.2 port 4022 ssh2 "
	line += strings.Repeat("x", 310-len(line)-1)
	for _, events := range []int{1, 1000} {
		records := make([]*logspb.LogRecord, events)
		for i := range records {
			records[i] = &logspb.LogRecord{
				TimeUnixNano: 1798102800500000000, Body: value(line),
				Attributes: []*commonpb.KeyValue{kv("log.file.path", "/var/log/auth.log"), kv("log.iostream", "stdout")},
			}
		}
		req := request([]*commonpb.KeyValue{kv("service.name", "sshd"), kv("host.name", "bastion")}, records...)
		object := `{"timeUnixNano":"1798102800500000000","body":{"stringValue":"` + line + `"},"attributes":[` +
			`{"key":"log.file.path","value":{"stringValue":"/var/log/auth.log"}},{"key":"log.iostream","value":{"stringValue":"stdout"}}]}`
		js := `{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"sshd"}},` +
			`{"key":"host.name","value":{"stringValue":"bastion"}}]},"scopeLogs":[{"scope":{"name":"filelog","version":"0.1"},` +
			`"logRecords":[` + strings.Repeat(object+",", events-1) + object + `]}]}]}`
		for _, body := range []struct {
			name, contentType string
			data              []byte
		}{{"protobuf", typeProtobuf, []byte(wire(b, req))}, {"json", typeJSON, []byte(js)}} {
			b.Run(body.name+"/events="+strconv.Itoa(events), func(b *testing.B) {
				serveBench(b, benchDoor(b), otlpPath, "Bearer "+bastionToken, body.data, events, "Content-Type", body.contentType)
			})
		}
	}
}
