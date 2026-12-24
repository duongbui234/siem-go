package normalize_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/google/go-cmp/cmp"

	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/normalize/ocsf"
	"github.com/duongbui234/siem-go/internal/normalize/parsers"
)

// Seam: Normalizer.Process với bản ghi của kênh HTTP, nơi bộ chuyển log bọc dòng gốc trong JSON
// (ADR-0040, LLD 03 mục 3.10).

// jsonApp đứng thay một parser đọc JSON, thứ giai đoạn này chưa có: nó mang tên "sshd" để nguồn web01
// dùng tới, và ghi lại đúng những byte được đưa vào.
type jsonApp struct{}

// Name trả tên mà bảng nguồn của bài khai cho web01.
func (jsonApp) Name() string { return "sshd" }

// Version trả phiên bản giả.
func (jsonApp) Version() string { return "0.0.1" }

// Format khai parser này đọc cả đối tượng JSON, nên vỏ không được bóc.
func (jsonApp) Format() parsers.Format { return parsers.JSON }

// Parse ghi đầu vào ra unmapped để bài đọc lại mà không cần trạng thái dùng chung.
func (jsonApp) Parse(_ context.Context, in parsers.Input) (ocsf.Event, error) {
	return ocsf.Event{Unmapped: map[string]string{"got": string(in.Payload)}}, nil
}

// wrapped xử lý line như một bản ghi HTTP thứ idx của web01 và trả sự kiện.
func wrapped(t *testing.T, n *normalize.Normalizer, idx uint64, line string) *eventv1.NormalizedEvent {
	t.Helper()
	env := envelope(t, "web01", idx, []byte(line))
	env.Channel, env.SourceAuth = ingestv1.Channel_CHANNEL_HTTP, ingestv1.SourceAuth_SOURCE_AUTH_TOKEN
	ev := process(t, n, record(t, env)).Event
	if ev == nil {
		t.Fatal("Process không ra sự kiện")
	}
	if string(ev.GetRawData()) != line {
		t.Errorf("raw_data = %q, muốn đúng dòng đã gửi %q", ev.GetRawData(), line)
	}
	return ev
}

// unmappedOf giải mã unmapped_json, bỏ ssh_version là khoá parser sshd tự thêm; nil khi không còn gì.
func unmappedOf(t *testing.T, ev *eventv1.NormalizedEvent) map[string]string {
	t.Helper()
	if ev.GetUnmappedJson() == "" {
		return nil
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(ev.GetUnmappedJson()), &m); err != nil {
		t.Fatalf("unmapped_json: %v", err)
	}
	delete(m, "ssh_version")
	if len(m) == 0 {
		return nil
	}
	return m
}

// TestNormalize_Envelope_INV04: parser đọc chữ nhận dòng bên trong vỏ, khoá còn lại đi vào unmapped;
// parser đọc JSON nhận cả đối tượng. Ở cả hai, raw_data là đúng dòng đã gửi (wrapped kiểm). Vỏ không
// đúng dạng thì parser nhận cả dòng và nó thành Base Event như mọi dòng lạ, không mất (INV-04).
func TestNormalize_Envelope_INV04(t *testing.T) {
	t.Parallel()
	const msg = `Failed password for root from 45.9.1.2 port 4022 ssh2`
	const header = `Nov 25 09:15:12 bastion sshd[811]: `
	login := []any{uint32(3002), "", "root"}
	unread := []any{uint32(0), "syntax", ""}
	tests := []struct {
		name     string
		line     string
		want     []any             // class_uid, parse_error, user_name
		envelope map[string]string // khoá "envelope.*" của unmapped
	}{
		{
			name: "Vector đọc tệp: message là cả dòng syslog",
			line: `{"message":"` + header + msg + `","host":"bastion","k8s":{"pod":"a"}}`,
			want: login, envelope: map[string]string{"envelope.host": "bastion", "envelope.k8s": `{"pod":"a"}`},
		},
		{
			name: "Vector đọc journald: message trần, kết thúc bằng LF",
			line: `{"message":"` + msg + `\n","n":7,"ok":true,"none":null}`,
			want: login, envelope: map[string]string{"envelope.n": "7", "envelope.ok": "true", "envelope.none": "null"},
		},
		{
			name: "Fluent Bit đọc tệp: khoá log",
			line: ` {"log":"` + header + msg + `","stream":"stdout"}`,
			want: login, envelope: map[string]string{"envelope.stream": "stdout"},
		},
		{
			name: "message không phải chuỗi thì xét log",
			line: `{"message":{"a":1},"log":"` + msg + `"}`,
			want: login, envelope: map[string]string{"envelope.message": `{"a":1}`},
		},
		{
			name: "message là null thì xét log",
			line: `{"message":null,"log":"` + msg + `"}`,
			want: login, envelope: map[string]string{"envelope.message": "null"},
		},
		{name: "không có message hay log", line: `{"msg":"` + msg + `"}`, want: unread},
		{name: "message là null", line: `{"message":null}`, want: unread},
		{name: "không phải đối tượng", line: `["` + msg + `"]`, want: unread},
		{name: "đối tượng bị cắt dở", line: `{"message":"` + msg, want: unread},
		{name: "hai đối tượng dính liền", line: `{"message":"a"}{"message":"b"}`, want: unread},
		{name: "vỏ bọc dòng lạ: vẫn giữ khoá ngoài", line: `{"message":"xin chào","host":"h"}`, want: unread, envelope: map[string]string{"envelope.host": "h"}},
	}
	text := newNormalizer(t)
	asJSON := newNormalizer(t, normalize.WithParser(jsonApp{}))
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ev := wrapped(t, text, 0, tt.line)
			got := []any{ev.GetClassUid(), ev.GetParseError(), ev.GetColumns().GetUserName()}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("class_uid, parse_error, user_name (-muốn +nhận):\n%s", diff)
			}
			if diff := cmp.Diff(tt.envelope, unmappedOf(t, ev)); diff != "" {
				t.Errorf("khoá của vỏ (-muốn +nhận):\n%s", diff)
			}
			if diff := cmp.Diff(map[string]string{"got": tt.line}, unmappedOf(t, wrapped(t, asJSON, 0, tt.line))); diff != "" {
				t.Errorf("parser đọc JSON phải nhận cả dòng (-muốn +nhận):\n%s", diff)
			}
		})
	}
}

// Cửa syslog là giao thức của chính dòng log: một dòng JSON tới qua đó không bị bóc.
func TestNormalize_EnvelopeOnlyOverHTTP(t *testing.T) {
	t.Parallel()
	line := `{"message":"Failed password for root from 45.9.1.2 port 4022 ssh2"}`
	ev := process(t, newNormalizer(t), record(t, envelope(t, "web01", 0, []byte(line)))).Event
	if ev == nil || ev.GetParseError() != "syntax" || ev.GetUnmappedJson() != "" {
		t.Errorf("dòng JSON qua syslog: parse_error %q, unmapped %q; muốn syntax, rỗng", ev.GetParseError(), ev.GetUnmappedJson())
	}
}

// TestNormalize_EnvelopeCannotSetSource_INV03: vỏ tự khai nguồn, parser, giờ hay khoá siem.* chỉ
// thành chữ dưới tiền tố envelope.; nguồn vẫn là của kết nối, giờ vẫn là giờ của dòng bên trong.
func TestNormalize_EnvelopeCannotSetSource_INV03(t *testing.T) {
	t.Parallel()
	line := `{"message":"Nov 25 09:15:12 bastion sshd[811]: Failed password for root from 45.9.1.2 port 4022 ssh2",` +
		`"siem.source_id":"db-01","source_id":"db-01","siem":{"source_id":"db-01"},"parser":"syslog5424",` +
		`"time":"1999-01-01T00:00:00Z","timestamp":"1999-01-01T00:00:00Z"}`
	ev := wrapped(t, newNormalizer(t), 0, line)
	if ev.GetSourceId() != "web01" || ev.GetParser() != "sshd" || ev.GetTimeSuspect() {
		t.Errorf("source_id %q, parser %q, time_suspect %v; muốn web01, sshd, false", ev.GetSourceId(), ev.GetParser(), ev.GetTimeSuspect())
	}
	if got := ev.GetTime().AsTime().Format("2006-01-02T15:04:05Z"); got != "2026-11-25T02:15:12Z" {
		t.Errorf("time = %s, muốn giờ của dòng bên trong 2026-11-25T02:15:12Z", got)
	}
	var o struct{ Siem ocsf.Siem }
	if err := json.Unmarshal(ev.GetOcsfJson(), &o); err != nil {
		t.Fatalf("ocsf_json: %v", err)
	}
	if o.Siem.SourceID != "web01" {
		t.Errorf("siem.source_id = %q, muốn web01", o.Siem.SourceID)
	}
	want := map[string]string{
		"envelope.siem.source_id": "db-01", "envelope.source_id": "db-01", "envelope.siem": `{"source_id":"db-01"}`,
		"envelope.parser": "syslog5424", "envelope.time": "1999-01-01T00:00:00Z", "envelope.timestamp": "1999-01-01T00:00:00Z",
	}
	if diff := cmp.Diff(want, unmappedOf(t, ev)); diff != "" {
		t.Errorf("unmapped (-muốn +nhận):\n%s", diff)
	}
}

// TestNormalize_DottedKeyClash_Nano3: dòng có cả "a.b" và "a":{"b":…} không đụng khoá vì không khoá
// lồng nào bị bung ra. Nó và hai dòng quanh nó đều thành sự kiện đăng nhập.
func TestNormalize_DottedKeyClash_Nano3(t *testing.T) {
	t.Parallel()
	const msg = `Failed password for root from 45.9.1.2 port 4022 ssh2`
	lines := []string{
		`{"message":"` + msg + `"}`,
		`{"message":"` + msg + `","a.b":"phẳng","a":{"b":"lồng"}}`,
		`{"message":"` + msg + `"}`,
	}
	n := newNormalizer(t)
	for i, line := range lines {
		ev := wrapped(t, n, uint64(i), line) //nolint:gosec // G115: chỉ số nhỏ của bài
		if ev.GetClassUid() != ocsf.ClassAuthentication {
			t.Errorf("dòng %d: class_uid %d, parse_error %q", i, ev.GetClassUid(), ev.GetParseError())
		}
		if i == 1 {
			want := map[string]string{"envelope.a.b": "phẳng", "envelope.a": `{"b":"lồng"}`}
			if diff := cmp.Diff(want, unmappedOf(t, ev)); diff != "" {
				t.Errorf("unmapped (-muốn +nhận):\n%s", diff)
			}
		}
	}
}
