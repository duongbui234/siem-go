package ingest

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"
	"unicode/utf8"

	"github.com/google/go-cmp/cmp"

	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/ingest/identity"
	"github.com/duongbui234/siem-go/internal/ingest/publish"
)

// hecAuth là header Authorization của một bên gửi HEC đúng.
var hecAuth = []string{"Splunk " + bastionToken}

// hecCall là một yêu cầu HEC đúng tới path với thân body; header là các cặp tên, giá trị thêm vào.
func hecCall(path, body string, header ...string) call {
	h := http.Header{}
	for i := 0; i+1 < len(header); i += 2 {
		h.Set(header[i], header[i+1])
	}
	return call{path: path, body: body, auth: hecAuth, header: h}
}

// hecReply là thân trả lời của HEC.
type hecReply struct {
	Text   string `json:"text"`
	Code   int    `json:"code"`
	Number *int   `json:"invalid-event-number"`
}

// expectHEC kiểm mã HTTP và code của một câu trả lời HEC, rồi trả thân đã đọc. Mọi 503 phải kèm Retry-After.
func expectHEC(t *testing.T, w *httptest.ResponseRecorder, status, code int) hecReply {
	t.Helper()
	if w.Code != status {
		t.Fatalf("mã %d %s, muốn %d code %d", w.Code, w.Body.String(), status, code)
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, muốn application/json", ct)
	}
	var reply hecReply
	if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil {
		t.Fatalf("thân %q: %v", w.Body.String(), err)
	}
	if reply.Code != code {
		t.Errorf("code = %d (%s), muốn %d", reply.Code, reply.Text, code)
	}
	if reply.Text == "" {
		t.Error("thiếu text")
	}
	if status == http.StatusServiceUnavailable && w.Header().Get("Retry-After") == "" {
		t.Error("503 không kèm Retry-After")
	}
	return reply
}

// hecRecord là phần của một RawRecord mà các bài HEC so.
type hecRecord struct {
	Payload    string
	ID         string // phần đem băm, đã kiểm bằng event_id
	Attributes map[string]string
	Time       string // RFC 3339 của envelope_time, rỗng là vắng mặt
	Problem    string
}

// hecRecords đổi bản ghi đã giao thành hecRecord, kiểm event_id của bản thứ i bằng phần băm ids[i] và mã lô batch,
// cùng các trường danh tính mà phần vỏ không được đụng tới.
func hecRecords(t *testing.T, recs []*ingestv1.RawRecord, batch string, hashed []string) []hecRecord {
	t.Helper()
	out := make([]hecRecord, len(recs))
	for i, rec := range recs {
		if rec.GetSourceId() != "bastion" || rec.GetChannel() != ingestv1.Channel_CHANNEL_SPLUNK_HEC ||
			rec.GetSourceAuth() != ingestv1.SourceAuth_SOURCE_AUTH_TOKEN || rec.GetRecordIndex() != uint64(i) || //nolint:gosec // G115: chỉ số nhỏ
			rec.GetIdempotencyKey() != batch {
			t.Errorf("bản ghi %d: nguồn %q, kênh %v, auth %v, số %d, lô %q", i, rec.GetSourceId(), rec.GetChannel(),
				rec.GetSourceAuth(), rec.GetRecordIndex(), rec.GetIdempotencyKey())
		}
		out[i] = hecRecord{Payload: string(rec.GetPayload()), Attributes: rec.GetAttributes(), Problem: rec.GetEnvelopeError()}
		if rec.GetEnvelopeTime() != nil {
			out[i].Time = rec.GetEnvelopeTime().AsTime().Format(time.RFC3339Nano)
		}
		if i < len(hashed) {
			want := ids.HTTPEventID(testInstall, "bastion", batch, uint64(i), []byte(hashed[i])) //nolint:gosec // G115: chỉ số nhỏ
			if string(rec.GetEventId()) != string(want[:]) {
				t.Errorf("bản ghi %d: event_id không băm đúng %q", i, hashed[i])
			}
			out[i].ID = hashed[i]
		}
	}
	return out
}

// Đối tượng nối nhau, xuống dòng hay không, và một mảng đều tách ra từng sự kiện; payload là chuỗi của "event" hay
// JSON của nó, event_id băm trên byte của CẢ đối tượng kể cả phần vỏ (ADR-0036, LLD 10 mục 3.9). Đường
// /services/collector, /event và /event/1.0 đọc như nhau.
func TestHEC_Records(t *testing.T) {
	t.Parallel()
	a := `{"event":"Failed password for root","time":1426279439.123,"host":"web-9","source":"/var/log/auth.log","sourcetype":"linux_secure","index":"main"}`
	b := `{"event":{"message":"hai","n":[1, 2]},"fields":{"env":"prod","n":7,"ok":true,"deep":{"k": "v"},"nil":null}}`
	c := `{"time":"1426279440","event":"chữ có \"nháy\"\n và xuống dòng"}`
	want := []hecRecord{
		{
			Payload: "Failed password for root", ID: a, Time: "2015-03-13T20:43:59.123Z",
			Attributes: map[string]string{"host": "web-9", "source": "/var/log/auth.log", "sourcetype": "linux_secure", "index": "main"},
		},
		{
			Payload: `{"message":"hai","n":[1, 2]}`, ID: b,
			Attributes: map[string]string{"fields.env": "prod", "fields.n": "7", "fields.ok": "true", "fields.deep": `{"k":"v"}`, "fields.nil": "null"},
		},
		{Payload: "chữ có \"nháy\"\n và xuống dòng", ID: c, Time: "2015-03-13T20:44:00Z"},
	}
	tests := []struct {
		name string
		path string
		body string
	}{
		{name: "nối liền", path: "/services/collector", body: a + b + c},
		{name: "mỗi đối tượng một dòng", path: "/services/collector/event", body: a + "\n" + b + "\r\n" + c + "\n"},
		{name: "mảng", path: "/services/collector/event/1.0", body: " [" + a + ",\n " + b + " , " + c + "]\n "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := newDoor(t, publish.Limits{})
			d.kafka.auto = true
			w := d.do(t.Context(), hecCall(tt.path, tt.body, "Idempotency-Key", "h-1"))
			expectHEC(t, w, http.StatusOK, 0)
			if diff := cmp.Diff(want, hecRecords(t, d.kafka.sent(t), "h-1", []string{a, b, c})); diff != "" {
				t.Errorf("bản ghi (-muốn +nhận):\n%s", diff)
			}
		})
	}
}

// Basic với mật khẩu là token cũng là một bên gửi HEC đúng; header kênh bị bỏ qua, và thân nén gzip được nhận như ở
// mọi cửa HTTP.
func TestHEC_BasicAuthAndGzip(t *testing.T) {
	t.Parallel()
	d := newDoor(t, publish.Limits{})
	d.kafka.auto = true
	req := hecCall("/services/collector", string(gzipped(t, []byte(`{"event":"một"}`))), "Content-Encoding", "gzip", "X-Splunk-Request-Channel", "bất kỳ")
	req.auth = []string{"Basic " + basic("x", bastionToken)}
	expectHEC(t, d.do(t.Context(), req), http.StatusOK, 0)
	if n := len(d.kafka.sent(t)); n != 1 {
		t.Errorf("%d bản ghi, muốn 1", n)
	}
}

// basic mã hoá cặp tên, mật khẩu của HTTP Basic.
func basic(user, password string) string {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", http.NoBody)
	r.SetBasicAuth(user, password)
	return strings.TrimPrefix(r.Header.Get("Authorization"), "Basic ")
}

// Đường /raw tách dòng như /ingest; host, source, sourcetype, index lấy từ tham số địa chỉ và gắn vào MỌI dòng.
// Phần vỏ cũng đi vào event_id, nên hai lô cùng dòng mà khác host là hai sự kiện (ADR-0036); không có tham số thì
// phần băm là chính dòng đó. Tham số khác, kể cả token, bị bỏ qua.
func TestHEC_Raw(t *testing.T) {
	t.Parallel()
	body := "<86>Dec 24 09:01:12 web-01 sshd[811]: một\n\nhai\r\n"
	query := url.Values{"host": {"web-9"}, "sourcetype": {"linux_secure"}, "token": {"sgo_khong-dung"}, "channel": {"c"}, "index": {""}}
	for _, path := range []string{"/services/collector/raw", "/services/collector/raw/1.0"} {
		d := newDoor(t, publish.Limits{})
		d.kafka.auto = true
		expectHEC(t, d.do(t.Context(), hecCall(path+"?"+query.Encode(), body, "Idempotency-Key", "r-1")), http.StatusOK, 0)
		recs := d.kafka.sent(t)
		if len(recs) != 2 {
			t.Fatalf("%s: %d bản ghi, muốn 2", path, len(recs))
		}
		want := map[string]string{"host": "web-9", "sourcetype": "linux_secure"}
		for i, rec := range recs {
			if diff := cmp.Diff(want, rec.GetAttributes()); diff != "" {
				t.Errorf("attributes (-muốn +nhận):\n%s", diff)
			}
			if rec.GetRecordIndex() != uint64(i*2) { //nolint:gosec // G115: chỉ số nhỏ
				t.Errorf("số dòng %d, muốn %d: dòng trống vẫn chiếm một số", rec.GetRecordIndex(), i*2)
			}
		}
		plain := newDoor(t, publish.Limits{})
		plain.kafka.auto = true
		expectHEC(t, plain.do(t.Context(), hecCall(path, body, "Idempotency-Key", "r-1")), http.StatusOK, 0)
		bare := plain.kafka.sent(t)
		if bare[0].GetAttributes() != nil {
			t.Errorf("không có tham số mà có attributes %v", bare[0].GetAttributes())
		}
		if first := ids.HTTPEventID(testInstall, "bastion", "r-1", 0, []byte("<86>Dec 24 09:01:12 web-01 sshd[811]: một")); string(bare[0].GetEventId()) != string(first[:]) {
			t.Errorf("không có phần vỏ thì event_id băm trên dòng")
		}
		if string(recs[0].GetEventId()) == string(bare[0].GetEventId()) {
			t.Errorf("khác phần vỏ mà cùng event_id")
		}
	}
}

// Phần vỏ tự khai nguồn nào cũng chỉ thành thuộc tính: nguồn là của token (INV-03, T-01). Đường normalizer đưa
// chúng vào unmapped["envelope.…"] được thử ở TestNormalize_EnvelopeAttributes_INV03_T01.
func TestHEC_HostDoesNotChooseSource_INV03_T01(t *testing.T) {
	t.Parallel()
	d := newDoor(t, publish.Limits{})
	d.kafka.auto = true
	body := `{"event":"x","host":"web-01","index":"web-01","sourcetype":"web-01","source":"web-01",` +
		`"source_id":"web-01","source_auth":"mtls","fields":{"source_id":"web-01","siem.source_id":"web-01"}}`
	expectHEC(t, d.do(t.Context(), hecCall("/services/collector/event", body)), http.StatusOK, 0)
	rec := d.kafka.sent(t)[0]
	if rec.GetSourceId() != "bastion" || rec.GetSourceAuth() != ingestv1.SourceAuth_SOURCE_AUTH_TOKEN {
		t.Errorf("phần vỏ đổi được danh tính: nguồn %q, auth %v", rec.GetSourceId(), rec.GetSourceAuth())
	}
	want := map[string]string{
		"host": "web-01", "index": "web-01", "sourcetype": "web-01", "source": "web-01",
		"fields.source_id": "web-01", "fields.siem.source_id": "web-01",
	}
	if diff := cmp.Diff(want, rec.GetAttributes()); diff != "" {
		t.Errorf("attributes (-muốn +nhận):\n%s", diff)
	}
}

// Đối tượng không có "event", hay "event" trống, được giữ NGUYÊN làm payload và mang lý do; phần vỏ hỏng (time, fields
// sai kiểu) thì giữ sự kiện và mang lý do. Không trả 400 cho cả lô: client sẽ bỏ cả lô vì một dòng (INV-04).
func TestHEC_MissingEventKept_INV04(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		object     string
		payload    string // rỗng: cả đối tượng
		problem    string
		attributes map[string]string
		time       string
	}{
		{name: "thiếu event", object: `{"host":"h","message":"x"}`, problem: "no event field", attributes: map[string]string{"host": "h"}},
		{name: "đối tượng rỗng", object: `{}`, problem: "no event field"},
		{name: "event null", object: `{"event":null}`, problem: "blank event"},
		{name: "event chuỗi rỗng", object: `{"event":""}`, problem: "blank event"},
		{name: "event là số", object: `{"event":42}`, payload: "42"},
		{name: "event là mảng", object: `{"event":["a",1]}`, payload: `["a",1]`},
		{name: "time không đọc được", object: `{"event":"x","time":"hôm qua"}`, payload: "x", problem: "invalid time"},
		{name: "time âm", object: `{"event":"x","time":-5}`, payload: "x", problem: "invalid time"},
		{name: "time quá xa", object: `{"event":"x","time":1e30}`, payload: "x", problem: "invalid time"},
		{name: "time là đối tượng", object: `{"event":"x","time":{}}`, payload: "x", problem: "invalid time"},
		{name: "time null là không ghi", object: `{"event":"x","time":null}`, payload: "x"},
		{name: "time rỗng là không ghi", object: `{"event":"x","time":""}`, payload: "x"},
		{name: "time có phần lẻ dạng chuỗi", object: `{"event":"x","time":"1426279439.5"}`, payload: "x", time: "2015-03-13T20:43:59.5Z"},
		{name: "fields không phải đối tượng", object: `{"event":"x","fields":["a"]}`, payload: "x", problem: "fields is not an object", attributes: map[string]string{"fields": `["a"]`}},
		{name: "fields null là không có", object: `{"event":"x","fields":null}`, payload: "x"},
		{name: "host là số", object: `{"event":"x","host":5,"source":null}`, payload: "x", attributes: map[string]string{"host": "5"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := newDoor(t, publish.Limits{})
			d.kafka.auto = true
			other := `{"event":"dòng bên cạnh"}`
			expectHEC(t, d.do(t.Context(), hecCall("/services/collector/event", tt.object+other, "Idempotency-Key", "m")), http.StatusOK, 0)
			recs := d.kafka.sent(t)
			if len(recs) != 2 {
				t.Fatalf("%d bản ghi, muốn 2", len(recs))
			}
			payload := tt.payload
			if payload == "" {
				payload = tt.object
			}
			want := hecRecord{Payload: payload, ID: tt.object, Attributes: tt.attributes, Problem: tt.problem, Time: tt.time}
			if diff := cmp.Diff(want, hecRecords(t, recs, "m", []string{tt.object, other})[0]); diff != "" {
				t.Errorf("bản ghi (-muốn +nhận):\n%s", diff)
			}
		})
	}
}

// Phần vỏ có trần: 256 thuộc tính và 64 KiB mỗi bản ghi, chuỗi quá dài bị cắt ở ranh giới ký tự; thuộc tính của
// đường /raw lặp lại ở mọi dòng nên cả lô có thêm một trần. Quá trần thì giữ bản ghi và nói ra, không rớt (INV-04,
// INV-10, T-65). Thứ tự xét là host, source, sourcetype, index rồi fields theo thứ tự trong thân, nên cắt ở đâu là cố định.
func TestHEC_AttributeLimits_T65(t *testing.T) {
	t.Parallel()
	d := newDoor(t, publish.Limits{})
	d.kafka.auto = true
	var fields strings.Builder
	fields.WriteString(`"f000":"v"`)
	for i := 1; i < 300; i++ {
		fields.WriteString(`,"f` + string(rune('0'+i/100)) + string(rune('0'+i/10%10)) + string(rune('0'+i%10)) + `":"v"`)
	}
	many := `{"event":"nhiều","host":"h","fields":{` + fields.String() + `}}`
	long := `{"event":"dài","fields":{"a":"` + strings.Repeat("é", 40<<10) + `","b":"ngắn"}}`
	expectHEC(t, d.do(t.Context(), hecCall("/services/collector/event", many+long)), http.StatusOK, 0)
	recs := d.kafka.sent(t)

	got := recs[0].GetAttributes()
	if len(got) != maxAttributes || got["host"] != "h" || got["fields.f254"] != "v" || got["fields.f255"] != "" {
		t.Errorf("%d thuộc tính, host %q, f254 %q, f255 %q; muốn %d, h, v, rỗng", len(got), got["host"], got["fields.f254"], got["fields.f255"], maxAttributes)
	}
	if recs[0].GetEnvelopeError() != "envelope attributes exceed the limit" {
		t.Errorf("envelope_error = %q", recs[0].GetEnvelopeError())
	}
	size := 0
	for k, v := range recs[1].GetAttributes() {
		size += len(k) + len(v)
		if !utf8.ValidString(v) {
			t.Errorf("giá trị của %s bị cắt giữa một ký tự", k)
		}
	}
	if size > maxAttributeBytes || size < maxAttributeBytes-4 || recs[1].GetEnvelopeError() != "envelope attributes exceed the limit" {
		t.Errorf("tổng %d byte, envelope_error %q; muốn sát %d và có lý do", size, recs[1].GetEnvelopeError(), maxAttributeBytes)
	}
	if held := d.pub.Held(); held != 0 {
		t.Errorf("còn giữ %d byte", held)
	}
}

// Trên /raw, tham số địa chỉ lặp ở mỗi dòng: 10.000 dòng nhân vài KiB là hàng chục MiB. Qua trần của lô thì các
// dòng sau giữ payload, bỏ thuộc tính và mang lý do; dòng đầu vẫn đủ.
func TestHEC_RawBatchAttributeLimit_T65(t *testing.T) {
	t.Parallel()
	d := newDoor(t, publish.Limits{})
	d.kafka.auto = true
	host := strings.Repeat("h", 8<<10)
	lines := maxBatchAttributeBytes/(8<<10) + 100
	if lines > maxRecordsPerBatch {
		t.Fatalf("trần của lô cần %d dòng, quá trần số dòng: bài không thử được", lines)
	}
	expectHEC(t, d.do(t.Context(), hecCall("/services/collector/raw?host="+host, strings.Repeat("a\n", lines))), http.StatusOK, 0)
	recs := d.kafka.sent(t)
	total, cut := 0, 0
	for _, rec := range recs {
		for k, v := range rec.GetAttributes() {
			total += len(k) + len(v)
		}
		if rec.GetEnvelopeError() == "batch envelope attributes exceed the limit" {
			cut++
			if len(rec.GetAttributes()) != 0 {
				t.Fatalf("bản ghi vượt trần của lô vẫn mang thuộc tính")
			}
		}
	}
	if len(recs) != lines || total > maxBatchAttributeBytes || cut == 0 || recs[0].GetAttributes()["host"] != host {
		t.Errorf("%d bản ghi, %d byte thuộc tính, %d bản bị bỏ thuộc tính", len(recs), total, cut)
	}
}

// Mỗi đường, mỗi tình huống đúng mã của bảng ở LLD 10 mục 3.9. Lô bị từ chối thì không bản ghi nào vào Kafka và
// chỗ đã giữ được trả.
func TestHEC_ResponseCodes(t *testing.T) {
	t.Parallel()
	event := `{"event":"x"}`
	tests := []struct {
		name   string
		call   call
		setup  func(*door)
		status int
		code   int
		number int // invalid-event-number; -1 là không có
	}{
		{name: "200", call: hecCall("/services/collector", event), status: 200, code: 0, number: -1},
		{name: "thiếu token", call: call{path: "/services/collector/event", body: event, auth: []string{}}, status: 401, code: 2, number: -1},
		{name: "hai header", call: call{path: "/services/collector/event", body: event, auth: []string{"Splunk a", "Splunk b"}}, status: 401, code: 3, number: -1},
		{name: "scheme lạ", call: call{path: "/services/collector/event", body: event, auth: []string{"Bearer " + bastionToken}}, status: 401, code: 3, number: -1},
		{name: "Splunk không có token", call: call{path: "/services/collector/event", body: event, auth: []string{"Splunk "}}, status: 401, code: 3, number: -1},
		{name: "Basic hỏng", call: call{path: "/services/collector/event", body: event, auth: []string{"Basic !!!"}}, status: 401, code: 3, number: -1},
		{name: "token lạ", call: call{path: "/services/collector/event", body: event, auth: []string{"Splunk sgo_la"}}, status: 403, code: 4, number: -1},
		{name: "token không phải của siem-go", call: call{path: "/services/collector/raw", body: "a", auth: []string{"Splunk 6f1c2a9e-0d4b"}}, status: 403, code: 4, number: -1},
		{name: "token đã thu hồi", call: hecCall("/services/collector/event", event), setup: func(d *door) { d.dir.set(bastionToken, "", identity.Revoked) }, status: 403, code: 4, number: -1},
		{name: "token trên địa chỉ không dùng", call: call{path: "/services/collector/event?token=" + bastionToken, body: event, auth: []string{}}, status: 401, code: 2, number: -1},
		{name: "thân rỗng", call: hecCall("/services/collector/event", ""), status: 400, code: 5, number: -1},
		{name: "chỉ khoảng trắng", call: hecCall("/services/collector", " \n\t "), status: 400, code: 5, number: -1},
		{name: "mảng rỗng", call: hecCall("/services/collector/event", "[]"), status: 400, code: 5, number: -1},
		{name: "raw rỗng", call: hecCall("/services/collector/raw", "\n\n"), status: 400, code: 5, number: -1},
		{name: "JSON hỏng", call: hecCall("/services/collector/event", "{hỏng"), status: 400, code: 6, number: 0},
		{name: "hỏng ở sự kiện thứ hai", call: hecCall("/services/collector/event", event+"{\"event\":"), status: 400, code: 6, number: 1},
		{name: "dấu phẩy giữa hai đối tượng", call: hecCall("/services/collector/event", event+","+event), status: 400, code: 6, number: 1},
		{name: "rác sau sự kiện", call: hecCall("/services/collector/event", event+"}"), status: 400, code: 6, number: 1},
		{name: "không phải đối tượng", call: hecCall("/services/collector/event", event+`"chuỗi"`), status: 400, code: 6, number: 1},
		{name: "null", call: hecCall("/services/collector/event", "null"), status: 400, code: 6, number: 0},
		{name: "mảng chưa đóng", call: hecCall("/services/collector/event", "["+event), status: 400, code: 6, number: 1},
		{name: "rác sau mảng", call: hecCall("/services/collector/event", "["+event+"] x"), status: 400, code: 6, number: 1},
		{name: "quá 4 MiB", call: hecCall("/services/collector/event", strings.Repeat(" ", maxBodyBytes+1)), status: 413, code: 6, number: -1},
		{name: "quá 10.000 sự kiện", call: hecCall("/services/collector/event", strings.Repeat("{}", maxRecordsPerBatch+1)), status: 413, code: 6, number: -1},
		{name: "raw quá 10.000 dòng", call: hecCall("/services/collector/raw", strings.Repeat("a\n", maxRecordsPerBatch+1)), status: 413, code: 6, number: -1},
		{name: "gzip hỏng", call: hecCall("/services/collector", "không nén", "Content-Encoding", "gzip"), status: 400, code: 6, number: -1},
		{name: "kiểu nén khác", call: hecCall("/services/collector", event, "Content-Encoding", "br"), status: 415, code: 6, number: -1},
		{name: "mã lô sai", call: hecCall("/services/collector", event, "Idempotency-Key", strings.Repeat("k", maxBatchIDLen+1)), status: 400, code: 6, number: -1},
		{name: "ack", call: hecCall("/services/collector/ack", `{"acks":[1]}`), status: 400, code: 14, number: -1},
		{name: "ack 1.0", call: hecCall("/services/collector/ack/1.0", ""), status: 400, code: 14, number: -1},
		{name: "ack không token", call: call{path: "/services/collector/ack", auth: []string{}}, status: 401, code: 2, number: -1},
		{name: "đường lạ", call: hecCall("/services/collector/khac", event), status: 404, code: 404, number: -1},
		{name: "đường lạ không token", call: call{path: "/services/collector/khac", auth: []string{}}, status: 401, code: 2, number: -1},
		{name: "không phải POST", call: call{method: http.MethodGet, path: "/services/collector/event", auth: hecAuth}, status: 405, code: 405, number: -1},
		{name: "POST vào health cần token", call: call{path: "/services/collector/health", auth: []string{}}, status: 401, code: 2, number: -1},
		{name: "POST vào health", call: hecCall("/services/collector/health", ""), status: 405, code: 405, number: -1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := newDoor(t, publish.Limits{})
			d.kafka.auto = true
			if tt.setup != nil {
				tt.setup(d)
			}
			w := d.do(t.Context(), tt.call)
			reply := expectHEC(t, w, tt.status, tt.code)
			number := -1
			if reply.Number != nil {
				number = *reply.Number
			}
			if number != tt.number {
				t.Errorf("invalid-event-number = %d, muốn %d", number, tt.number)
			}
			if n := len(d.kafka.sent(t)); tt.status != 200 && n != 0 {
				t.Errorf("%d bản ghi được giao dù lô bị từ chối", n)
			}
			if held := d.pub.Held(); held != 0 {
				t.Errorf("còn giữ %d byte", held)
			}
			authFailed := tt.status == 401 || tt.status == 403
			if got := w.Header().Get("Connection") == "close"; got != authFailed {
				t.Errorf("Connection: close = %v, muốn %v", got, authFailed)
			}
		})
	}
}

// Kẻ gọi không biết token chỉ thấy câu từ chối; log không có token lẫn nội dung sự kiện.
func TestHEC_LogsNoSecrets_T11(t *testing.T) {
	t.Parallel()
	d := newDoor(t, publish.Limits{})
	d.kafka.auto = true
	d.do(t.Context(), hecCall("/services/collector/event", `{"event":"mật khẩu hunter2","time":"x"}`))
	d.do(t.Context(), call{path: "/services/collector/event", body: "{hunter2", auth: hecAuth})
	d.do(t.Context(), call{path: "/services/collector/event?token=hunter2", auth: []string{"Splunk sgo_bi-mat-hunter2"}})
	if s := d.logs.String(); strings.Contains(s, "hunter2") || strings.Contains(s, bastionToken) {
		t.Errorf("log chép bí mật: %s", s)
	}
}

// Lỗi phía siem-go luôn là 503 kèm Retry-After và code 9, không bao giờ 500, 401 hay 403: bên gửi giữ lại thay vì bỏ
// (ca nano số 4).
func TestHEC_OursIs503_Nano4(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		setup func(*testing.T, *door)
		call  call
	}{
		{name: "chưa có bản chụp", setup: func(_ *testing.T, d *door) { d.dir.set(bastionToken, "", identity.Unsure) }},
		{
			name: "bản chụp cũ, token lạ", setup: func(_ *testing.T, d *door) { d.dir.set("sgo_moi", "", identity.Unsure) },
			call: call{path: "/services/collector/event", body: `{"event":"x"}`, auth: []string{"Splunk sgo_moi"}},
		},
		{name: "hàng đợi đóng", setup: func(_ *testing.T, d *door) { d.queue.set("queue is full") }},
		{name: "tiến trình hết chỗ", setup: func(t *testing.T, d *door) { hogSource(t, d, "web-01", publish.DefaultTotalQueueBytes) }},
		{name: "nguồn quá nhanh", setup: func(t *testing.T, d *door) { hogSource(t, d, "bastion", publish.DefaultSourceQueueBytes) }},
		{name: "producer từ chối", setup: func(_ *testing.T, d *door) { d.kafka.reject = errRejected }},
		{name: "panic", setup: func(_ *testing.T, d *door) { d.httpDoor.dir = panicDirectory{} }},
		{name: "đang tắt khi đọc thân", setup: func(_ *testing.T, d *door) { d.shutdown() }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := newDoor(t, publish.Limits{})
			tt.setup(t, d)
			c := tt.call
			if c.path == "" {
				c = hecCall("/services/collector/event", `{"event":"x"}`)
			}
			w := httptest.NewRecorder()
			recoverPanic(d.httpDoor, d.log).ServeHTTP(w, c.request(t.Context()))
			expectHEC(t, w, http.StatusServiceUnavailable, 9)
		})
	}
}

// hogSource giữ n byte của source suốt bài.
func hogSource(t *testing.T, d *door, source string, n int64) {
	t.Helper()
	b, err := d.pub.Admit(source, n)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Close)
}

// 200 chỉ sau khi Kafka xác nhận cả lô (INV-01): trước đó không có câu trả lời nào, quá hạn là 503 nói lô có thể đã
// ghi, Kafka báo lỗi cũng 503.
func TestHEC_Kafka_INV01(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d := newDoor(t, publish.Limits{})
		defer d.kafka.drain()
		ok := d.start(t.Context(), hecCall("/services/collector/event", `{"event":"a"}{"event":"b"}`))
		synctest.Wait()
		select {
		case w := <-ok:
			t.Fatalf("trả lời %d trước khi Kafka xác nhận", w.Code)
		default:
		}
		d.kafka.answer(t, 1, nil)
		synctest.Wait()
		select {
		case w := <-ok:
			t.Fatalf("trả lời %d khi mới xác nhận một nửa", w.Code)
		default:
		}
		d.kafka.answer(t, 1, nil)
		expectHEC(t, <-ok, http.StatusOK, 0)

		slow := d.start(t.Context(), hecCall("/services/collector/event", `{"event":"c"}`))
		time.Sleep(ackTimeout + time.Second)
		expectHEC(t, <-slow, http.StatusServiceUnavailable, 9)

		failed := d.start(t.Context(), hecCall("/services/collector/raw", "d"))
		synctest.Wait()
		d.kafka.drainWith(errRejected)
		expectHEC(t, <-failed, http.StatusServiceUnavailable, 9)
	})
}

// /health không cần token: 200 code 17 khi cửa nhận được, 503 code 18 khi hàng đợi đóng hay chưa có bản chụp
// (LLD 10 mục 3.9). Bản chụp cũ vì PostgreSQL chết vẫn là khoẻ: nguồn đã biết vẫn được nhận (INV-15).
func TestHEC_Health(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		setup  func(*door)
		status int
		code   int
	}{
		{name: "khoẻ", setup: func(*door) {}, status: 200, code: 17},
		{name: "token lạ đang là Unsure vì bản chụp cũ", setup: func(d *door) { d.dir.set(bastionToken, "", identity.Unsure) }, status: 200, code: 17},
		{name: "hàng đợi đóng", setup: func(d *door) { d.queue.set("queue is full") }, status: 503, code: 18},
		{name: "chưa có bản chụp", setup: func(d *door) { d.dir.unload() }, status: 503, code: 18},
		{name: "đang tắt", setup: func(d *door) { d.shutdown() }, status: 503, code: 18},
	}
	for _, path := range []string{"/services/collector/health", "/services/collector/health/1.0"} {
		for _, tt := range tests {
			t.Run(tt.name+" "+path, func(t *testing.T) {
				t.Parallel()
				d := newDoor(t, publish.Limits{})
				tt.setup(d)
				for _, method := range []string{http.MethodGet, http.MethodHead} {
					w := d.do(t.Context(), call{method: method, path: path, auth: []string{}})
					expectHEC(t, w, tt.status, tt.code)
				}
				if held := d.pub.Held(); held != 0 {
					t.Errorf("health giữ %d byte", held)
				}
			})
		}
	}
}

// FuzzHEC: với mọi thân và mọi chuỗi truy vấn, cả hai đường của HEC không panic, chỉ trả mã có trong bảng, và mỗi bản
// ghi đã giao thì mã hoá được, đúng nguồn, trong trần thuộc tính (T-65).
func FuzzHEC(f *testing.F) {
	for _, body := range []string{
		`{"event":"x","time":1426279439.123,"host":"h","fields":{"a":[1,{"b":null}]}}`,
		`[{"event":{"m":1}},{"nothing":true}]`,
		`{"event":"a"}{"event":"b"`, `{"event":"\ud800"}`, "{\"event\":\"\xff\",\"fields\":{\"k\":[\"\xfe\"]}}",
		"dòng một\nhai\n", "[", "[]", "null", `{"time":"999999999999999999999","event":1}`,
	} {
		f.Add(body, "host=h&source=%ff%00&index=i")
		f.Add(body, "")
	}
	f.Fuzz(func(t *testing.T, body, query string) {
		for _, path := range []string{"/services/collector/event", "/services/collector/raw"} {
			d := newDoor(t, publish.Limits{})
			d.kafka.auto = true
			c := hecCall(path, body)
			r := c.request(t.Context())
			r.URL.RawQuery = query
			w := httptest.NewRecorder()
			d.ServeHTTP(w, r)
			switch w.Code {
			case 200, 400, 413:
			default:
				t.Fatalf("%s: mã %d %s", path, w.Code, w.Body.String())
			}
			if !json.Valid(w.Body.Bytes()) {
				t.Fatalf("thân trả lời không phải JSON: %q", w.Body.String())
			}
			recs := d.kafka.sent(t)
			if w.Code != 200 && len(recs) != 0 {
				t.Fatalf("mã %d mà giao %d bản ghi", w.Code, len(recs))
			}
			if len(recs) > maxRecordsPerBatch {
				t.Fatalf("%d bản ghi", len(recs))
			}
			for _, rec := range recs {
				size := 0
				for k, v := range rec.GetAttributes() {
					size += len(k) + len(v)
				}
				if rec.GetSourceId() != "bastion" || len(rec.GetAttributes()) > maxAttributes || size > maxAttributeBytes {
					t.Fatalf("nguồn %q, %d thuộc tính, %d byte", rec.GetSourceId(), len(rec.GetAttributes()), size)
				}
			}
			if held := d.pub.Held(); held != 0 {
				t.Fatalf("còn giữ %d byte", held)
			}
		}
	})
}

// BenchmarkIngestHEC đo đường nóng của HEC: 1.000 sự kiện mỗi lô, mỗi sự kiện là một dòng sshd cùng host và
// sourcetype, so được với BenchmarkIngest cùng cỡ lô.
func BenchmarkIngestHEC(b *testing.B) {
	line := "<86>1 2026-12-24T09:00:00.000000Z bastion sshd 2211 - - Failed password for root from 45.9.1.2 port 4022 ssh2 "
	line += strings.Repeat("x", 310-len(line)-1)
	object, err := json.Marshal(map[string]any{"event": line, "time": 1798102800.5, "host": "bastion", "sourcetype": "linux_secure"})
	if err != nil {
		b.Fatal(err)
	}
	for _, events := range []int{1, 1000} {
		b.Run("events="+strconv.Itoa(events), func(b *testing.B) {
			door := benchDoor(b)
			body := []byte(strings.Repeat(string(object), events))
			serveBench(b, door, "/services/collector/event", "Splunk "+bastionToken, body, events)
		})
	}
}
