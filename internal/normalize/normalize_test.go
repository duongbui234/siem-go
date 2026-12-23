package normalize_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/normalize/catalog"
	"github.com/duongbui234/siem-go/internal/normalize/ocsf"
	"github.com/duongbui234/siem-go/internal/normalize/parsers"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/tenant/tenanttest"
)

// Seam: Normalizer.Process, hàm thuần từ một bản ghi ingest.raw tới đúng một đầu ra
// (spec Phase 1, Testing Decisions tầng 3: golden parser sshd và Base Event khi lỗi).

var update = flag.Bool("update", false, "ghi lại testdata/*.golden.json từ đầu ra hiện tại")

const registryYAML = `
storage_classes:
  - {storage_class: 0, name: standard-30d, hot_days: 7, retention_days: 30}
  - {storage_class: 2, name: long-365d, hot_days: 30, retention_days: 365}
tenants:
  - tenant_id: acme
    storage_class: 0
    eps_limit: 5000
    sources:
      - {source_id: web01, kind: linux-syslog, parser: sshd, timezone: Asia/Ho_Chi_Minh, cert_fingerprint_sha256: "ab"}
      - {source_id: plain, parser: syslog5424}
      - {source_id: legacy, parser: syslog3164}
      - {source_id: nop, parser: auto}
  - tenant_id: globex
    storage_class: 2
    sources:
      - {source_id: dc01, parser: sshd}
`

// receivedAt là lúc gateway nhận mọi bản ghi mẫu.
var receivedAt = time.Date(2026, 11, 25, 2, 20, 0, 0, time.UTC)

func newNormalizer(t testing.TB, opts ...normalize.Option) *normalize.Normalizer {
	t.Helper()
	cat, err := catalog.Parse([]byte(registryYAML))
	if err != nil {
		t.Fatalf("catalog.Parse: %v", err)
	}
	return normalize.NewNormalizer(cat, testkit.InstallGate(), opts...)
}

// process chạy Process cho bản ghi của đúng bản cài: lỗi ở đây chỉ có thể là mã lạ, tức bài sai.
func process(t *testing.T, n *normalize.Normalizer, r normalize.Record) normalize.Result {
	t.Helper()
	res, err := n.Process(t.Context(), r)
	if err != nil {
		t.Fatalf("Process: %v", err)
	}
	return res
}

// envelope dựng RawRecord như Ingest Gateway ghi cho kênh syslog TLS.
func envelope(t *testing.T, tenantID, sourceID string, idx uint64, payload []byte) *ingestv1.RawRecord {
	t.Helper()
	const conn = "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b"
	id, err := ids.LegacySyslogEventID(tenanttest.New(t, tenantID), sourceID, conn, idx)
	if err != nil {
		t.Fatalf("SyslogEventID: %v", err)
	}
	return &ingestv1.RawRecord{
		EnvelopeVersion: 1,
		EventId:         id[:],
		TenantId:        tenantID,
		SourceId:        sourceID,
		Channel:         ingestv1.Channel_CHANNEL_SYSLOG_TLS,
		ReceivedAt:      timestamppb.New(receivedAt),
		IngestAttemptId: "0193a1b2-c3d4-7e5f-8a9b-000000000001",
		ConnectionId:    conn,
		RecordIndex:     idx,
		Payload:         payload,
		InstallId:       testkit.InstallID[:],
		SourceAuth:      ingestv1.SourceAuth_SOURCE_AUTH_MTLS,
	}
}

func record(t *testing.T, key string, env *ingestv1.RawRecord) normalize.Record {
	t.Helper()
	b, err := proto.Marshal(env)
	if err != nil {
		t.Fatalf("proto.Marshal: %v", err)
	}
	return normalize.Record{Topic: "ingest.raw", Partition: 3, Offset: 42, Key: []byte(key), Value: b}
}

// view là phần của NormalizedEvent được so trong golden: OCSF đầy đủ cộng các trường envelope.
type view struct {
	OCSF         json.RawMessage `json:"ocsf"`
	Unmapped     string          `json:"unmapped_json,omitempty"`
	Time         string          `json:"time"`
	ClassUID     uint32          `json:"class_uid"`
	StatusID     uint32          `json:"status_id"`
	ParseError   string          `json:"parse_error,omitempty"`
	TimeSuspect  bool            `json:"time_suspect,omitempty"`
	UserName     string          `json:"user_name,omitempty"`
	SrcIP        string          `json:"src_ip,omitempty"`
	SrcPort      uint32          `json:"src_port,omitempty"`
	Hostname     string          `json:"device_hostname,omitempty"`
	StorageClass uint32          `json:"storage_class"`
	ColdAt       string          `json:"cold_at"`
	ExpiresAt    string          `json:"expires_at"`
}

func viewOf(t *testing.T, ev *eventv1.NormalizedEvent) view {
	t.Helper()
	v := view{
		OCSF:         ev.GetOcsfJson(),
		Unmapped:     ev.GetUnmappedJson(),
		Time:         ev.GetTime().AsTime().Format(time.RFC3339Nano),
		ClassUID:     ev.GetClassUid(),
		StatusID:     ev.GetStatusId(),
		ParseError:   ev.GetParseError(),
		TimeSuspect:  ev.GetTimeSuspect(),
		UserName:     ev.GetColumns().GetUserName(),
		SrcPort:      ev.GetColumns().GetSrcPort(),
		Hostname:     ev.GetColumns().GetDeviceHostname(),
		StorageClass: ev.GetStorageClass(),
		ColdAt:       ev.GetColdAt().AsTime().Format(time.RFC3339),
		ExpiresAt:    ev.GetExpiresAt().AsTime().Format(time.RFC3339),
	}
	if ip := ev.GetColumns().GetSrcIp(); len(ip) == 16 {
		v.SrcIP = netip.AddrFrom16([16]byte(ip)).String()
	}
	return v
}

// 20 dòng sshd mẫu (RFC 5424 và 3164, đủ dạng Accepted, Failed, Invalid user, IPv6, NILVALUE,
// năm của RFC 3164, lệch thời gian, dòng không phải xác thực, dòng hỏng) thành OCSF đúng golden.
// Golden đã được đối chiếu tay với 06-1 mục 5.2 và 5.6; đổi mapping thì tăng phiên bản parser
// và chạy lại với -update trong cùng commit.
func TestProcess_SSHDGolden(t *testing.T) {
	t.Parallel()
	in, err := os.ReadFile(filepath.Join("testdata", "sshd.in"))
	if err != nil {
		t.Fatalf("đọc testdata: %v", err)
	}
	n := newNormalizer(t)
	var got []view
	for i, line := range bytes.Split(bytes.TrimSuffix(in, []byte("\n")), []byte("\n")) {
		res := process(t, n, record(t, "acme|web01", envelope(t, "acme", "web01", uint64(i), line)))
		if res.Event == nil {
			t.Fatalf("dòng %d: Process = DLQ %v, muốn sự kiện", i+1, res.DeadLetter)
		}
		got = append(got, viewOf(t, res.Event))
	}
	if len(got) != 20 {
		t.Fatalf("testdata có %d dòng, muốn 20", len(got))
	}

	golden := filepath.Join("testdata", "sshd.golden.json")
	gotJSON, err := json.MarshalIndent(got, "", "  ")
	if err != nil {
		t.Fatalf("json: %v", err)
	}
	if *update {
		if err := os.WriteFile(golden, append(gotJSON, '\n'), 0o600); err != nil {
			t.Fatalf("ghi golden: %v", err)
		}
	}
	wantJSON, err := os.ReadFile(filepath.Join("testdata", "sshd.golden.json"))
	if err != nil {
		t.Fatalf("đọc golden: %v", err)
	}
	var want []view
	if err := json.Unmarshal(wantJSON, &want); err != nil {
		t.Fatalf("golden hỏng: %v", err)
	}
	// So từng dòng sau khi chuẩn hoá JSON, để diff chỉ ra đúng dòng lệch.
	if err := json.Unmarshal(gotJSON, &got); err != nil {
		t.Fatalf("json: %v", err)
	}
	for i := range want {
		if diff := cmp.Diff(canon(t, want[i]), canon(t, got[i])); diff != "" {
			t.Errorf("dòng %d (-muốn +nhận):\n%s", i+1, diff)
		}
	}
}

func canon(t *testing.T, v view) map[string]any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("json: %v", err)
	}
	return m
}

// Dòng sshd Failed: mapping 06-1 mục 5.2 kiểm bằng giá trị viết tay, độc lập với golden.
// metadata.tenant_uid lấy từ khoá Kafka dù STRUCTURED-DATA của dòng khai tenant khác (T-01, T-19).
func TestProcess_SSHDFailedPassword(t *testing.T) {
	t.Parallel()
	line := `<86>1 2026-11-25T09:15:02.123+07:00 acme-bastion-01 sshd 2211 - [siem@32473 tenant="globex"] Failed password for root from 45.9.1.2 port 51234 ssh2`
	res := process(t, newNormalizer(t), record(t, "acme|web01", envelope(t, "acme", "web01", 0, []byte(line))))
	ev := res.Event
	if ev == nil {
		t.Fatalf("Process = DLQ %v, muốn sự kiện", res.DeadLetter)
	}
	var o struct {
		ClassUID    int    `json:"class_uid"`
		CategoryUID int    `json:"category_uid"`
		ActivityID  int    `json:"activity_id"`
		TypeUID     int    `json:"type_uid"`
		StatusID    int    `json:"status_id"`
		SeverityID  int    `json:"severity_id"`
		Time        int64  `json:"time"`
		Auth        string `json:"auth_protocol"`
		User        struct{ Name string }
		Src         struct {
			IP   string
			Port int
		} `json:"src_endpoint"`
		Dst      struct{ Hostname string } `json:"dst_endpoint"`
		Metadata struct {
			Version   string
			UID       string
			TenantUID string `json:"tenant_uid"`
			Product   struct{ Name string }
		}
		RawData  *string         `json:"raw_data"`
		Unmapped json.RawMessage `json:"unmapped"`
	}
	if err := json.Unmarshal(ev.GetOcsfJson(), &o); err != nil {
		t.Fatalf("ocsf_json không phải JSON: %v", err)
	}
	if o.ClassUID != 3002 || o.CategoryUID != 3 || o.ActivityID != 1 || o.TypeUID != 300201 || o.StatusID != 2 || o.SeverityID != 2 {
		t.Errorf("lớp = %d/%d/%d/%d status %d severity %d, muốn 3002/3/1/300201 status 2 severity 2",
			o.ClassUID, o.CategoryUID, o.ActivityID, o.TypeUID, o.StatusID, o.SeverityID)
	}
	if o.Time != 1795572902123 { // 2026-11-25T02:15:02.123Z
		t.Errorf("time = %d, muốn 1795572902123", o.Time)
	}
	gotFields := []any{o.User.Name, o.Src.IP, o.Src.Port, o.Dst.Hostname, o.Auth}
	wantFields := []any{"root", "45.9.1.2", 51234, "acme-bastion-01", "password"}
	if diff := cmp.Diff(wantFields, gotFields); diff != "" {
		t.Errorf("user, src ip, src port, dst hostname, auth_protocol (-muốn +nhận):\n%s", diff)
	}
	if o.Metadata.Version != "1.10.0" || o.Metadata.TenantUID != "acme" || o.Metadata.UID != hex.EncodeToString(ev.GetEventId()) || o.Metadata.Product.Name != "OpenSSH" {
		t.Errorf("metadata = %+v, muốn version 1.10.0, tenant_uid acme, uid = event_id hex", o.Metadata)
	}
	// Dòng gốc và phần chưa hiểu đi bằng trường riêng, không nằm thêm lần nữa trong ocsf_json.
	if string(ev.GetRawData()) != line || ev.GetUnmappedJson() != `{"ssh_version":"ssh2"}` {
		t.Errorf("raw_data, unmapped_json = %q, %s; muốn dòng gốc và ssh_version ssh2", ev.GetRawData(), ev.GetUnmappedJson())
	}
	if o.RawData != nil || o.Unmapped != nil {
		t.Errorf("ocsf_json còn raw_data hay unmapped: %s", ev.GetOcsfJson())
	}
	if ev.GetTenantId() != "acme" || ev.GetOcsfVersion() != "1.10.0" || ev.GetParser() != "sshd" {
		t.Errorf("envelope = tenant %q, ocsf %q, parser %q", ev.GetTenantId(), ev.GetOcsfVersion(), ev.GetParser())
	}
	if c := ev.GetColumns(); c.GetUserName() != "root" || c.GetSrcPort() != 51234 ||
		!bytes.Equal(c.GetSrcIp(), netip.MustParseAddr("::ffff:45.9.1.2").AsSlice()) {
		t.Errorf("cột trích = %v, muốn root, ::ffff:45.9.1.2, 51234", c)
	}
}

// Bản ghi không parse được vẫn thành sự kiện: Base Event class 0 có siem.parse_error, raw_data
// giữ nguyên văn (06-1 mục 5.6). Không bản ghi nào biến mất vì parser kém.
func TestProcess_BaseEvent(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, source, payload string
		wantError, wantParser string
		wantHost              string
	}{
		{name: "dòng không có header syslog", source: "web01", payload: "garbage \x00\xff not syslog", wantError: "syntax", wantParser: "sshd"},
		{
			name: "header đọc được, MSG không phải xác thực", source: "web01",
			payload:   "<86>1 2026-11-25T02:15:15Z acme-bastion-01 sshd 1 - - Disconnected from user deploy 10.0.1.5 port 51514",
			wantError: "syntax", wantParser: "sshd", wantHost: "acme-bastion-01",
		},
		{name: "nguồn chưa có parser (auto chưa hỗ trợ ở Phase 1)", source: "nop", payload: "<86>1 - h a - - - x", wantError: "no_parser"},
		{name: "syslog5424 thuần thành Base Event không lỗi", source: "plain", payload: "<86>1 2026-11-25T02:15:15Z web-9 nginx 7 - - GET /", wantParser: "syslog5424", wantHost: "web-9"},
		{name: "syslog5424 gặp dòng 3164", source: "plain", payload: "<86>Nov 25 09:15:16 h sshd[2]: x", wantError: "syntax", wantParser: "syslog5424"},
		{name: "syslog3164 thuần", source: "legacy", payload: "<86>Nov 25 09:15:16 h-3164 cron[2]: x", wantParser: "syslog3164", wantHost: "h-3164"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := process(t, newNormalizer(t), record(t, "acme|"+tc.source, envelope(t, "acme", tc.source, 0, []byte(tc.payload))))
			ev := res.Event
			if ev == nil {
				t.Fatalf("Process = DLQ %v, muốn Base Event", res.DeadLetter)
			}
			if ev.GetClassUid() != 0 || ev.GetParseError() != tc.wantError || ev.GetParser() != tc.wantParser {
				t.Errorf("class_uid, parse_error, parser = %d, %q, %q; muốn 0, %q, %q",
					ev.GetClassUid(), ev.GetParseError(), ev.GetParser(), tc.wantError, tc.wantParser)
			}
			if !bytes.Equal(ev.GetRawData(), []byte(tc.payload)) {
				t.Errorf("raw_data = %q, muốn nguyên văn %q", ev.GetRawData(), tc.payload)
			}
			if got := ev.GetColumns().GetDeviceHostname(); got != tc.wantHost {
				t.Errorf("device_hostname = %q, muốn %q", got, tc.wantHost)
			}
			var o struct {
				Siem struct {
					ParseError string `json:"parse_error"`
				}
			}
			if err := json.Unmarshal(ev.GetOcsfJson(), &o); err != nil || o.Siem.ParseError != tc.wantError {
				t.Errorf("ocsf_json siem.parse_error = %q (err %v), muốn %q", o.Siem.ParseError, err, tc.wantError)
			}
		})
	}
}

// Dù dòng log chứa byte gì, kết quả vẫn mã hoá được thành bản ghi Kafka. Không mã hoá được thì
// normalizer thoát, khởi động lại đọc đúng dòng đó và thoát tiếp: một dòng làm cả đường ống đứng.
// Cột chuỗi trích ra phải khớp ocsf_json: mỗi byte hỏng thành một U+FFFD ở cả hai chỗ.
func FuzzProcess_AlwaysEncodes_T40(f *testing.F) {
	sources := []string{"web01", "plain", "legacy"}
	f.Add(uint8(0), []byte("<38>Dec 22 08:00:01 web01 sshd[1]: Failed password for invalid user \xff\xfe from 1.2.3.4 port 22 ssh2"))
	f.Add(uint8(0), []byte("<38>Dec 22 08:00:01 web\xff01 sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2"))
	f.Add(uint8(1), []byte("<86>1 2026-11-25T02:15:15Z web\xc3 nginx 7 - - GET /"))
	f.Add(uint8(2), []byte("<86>Nov 25 09:15:16 h\x80 cron[2]: x\x00"))
	n := newNormalizer(f)
	f.Fuzz(func(t *testing.T, src uint8, payload []byte) {
		source := sources[int(src)%len(sources)]
		res := process(t, n, record(t, "acme|"+source, envelope(t, "acme", source, 0, payload)))
		var msg proto.Message = res.Event
		if res.DeadLetter != nil {
			msg = res.DeadLetter
		}
		if _, err := proto.Marshal(msg); err != nil {
			t.Fatalf("proto.Marshal(%q) = %v", payload, err)
		}
		if res.Event == nil {
			return
		}
		var o struct {
			User   struct{ Name string }
			Device struct{ Hostname string }
		}
		if err := json.Unmarshal(res.Event.GetOcsfJson(), &o); err != nil {
			t.Fatalf("ocsf_json không phải JSON: %v", err)
		}
		if got := res.Event.GetColumns().GetUserName(); got != o.User.Name {
			t.Errorf("user_name = %q, ocsf_json user.name = %q", got, o.User.Name)
		}
	})
}

// Bản ghi không tin được envelope vào DLQ stage "normalize", giữ nguyên khoá và giá trị để
// phát lại; lý do là chuỗi cố định, không chứa nội dung bản ghi (T-17).
func TestProcess_DeadLetter(t *testing.T) {
	t.Parallel()
	good := envelope(t, "acme", "web01", 0, []byte("<86>1 - h sshd - - - x"))
	short := envelope(t, "acme", "web01", 0, []byte("x"))
	short.EventId = short.EventId[:8]
	tests := []struct {
		name       string
		rec        normalize.Record
		wantError  string
		wantTenant string
	}{
		{name: "khoá không có tenant hợp lệ", rec: record(t, "ACME|web01", good), wantError: "invalid record key"},
		{name: "envelope không giải mã được", rec: normalize.Record{Key: []byte("acme|web01"), Value: []byte{0xff, 0xff, 0xff}}, wantError: "decode envelope", wantTenant: "acme"},
		{name: "khoá acme, envelope globex (T-01)", rec: record(t, "acme|web01", envelope(t, "globex", "web01", 0, []byte("x"))), wantError: "envelope does not match record key", wantTenant: "acme"},
		{name: "nguồn của khoá khác envelope", rec: record(t, "acme|other", good), wantError: "envelope does not match record key", wantTenant: "acme"},
		{name: "event_id không đủ 16 byte", rec: record(t, "acme|web01", short), wantError: "invalid event id", wantTenant: "acme"},
		{name: "nguồn không có trong Registry", rec: record(t, "acme|ghost", envelope(t, "acme", "ghost", 0, []byte("x"))), wantError: "source not in registry", wantTenant: "acme"},
	}
	failedAt := time.Date(2026, 11, 25, 3, 0, 0, 0, time.UTC)
	n := newNormalizer(t, normalize.WithClock(func() time.Time { return failedAt }))
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := process(t, n, tc.rec)
			d := res.DeadLetter
			if d == nil || res.Event != nil {
				t.Fatalf("Process = %v, muốn chỉ DeadLetter", res)
			}
			if d.GetStage() != "normalize" || d.GetError() != tc.wantError || d.GetTenantId() != tc.wantTenant {
				t.Errorf("stage, error, tenant = %q, %q, %q; muốn normalize, %q, %q", d.GetStage(), d.GetError(), d.GetTenantId(), tc.wantError, tc.wantTenant)
			}
			if !bytes.Equal(d.GetKey(), tc.rec.Key) || !bytes.Equal(d.GetValue(), tc.rec.Value) {
				t.Errorf("DeadLetter không giữ nguyên khoá, giá trị gốc")
			}
			if d.GetSourcePartition() != tc.rec.Partition || d.GetSourceOffset() != tc.rec.Offset || !d.GetFailedAt().AsTime().Equal(failedAt) {
				t.Errorf("toạ độ = %d/%d lúc %v, muốn %d/%d lúc %v", d.GetSourcePartition(), d.GetSourceOffset(), d.GetFailedAt().AsTime(), tc.rec.Partition, tc.rec.Offset, failedAt)
			}
		})
	}
}

// panicParser mô phỏng parser có lỗi lập trình gặp một dòng lạ.
type panicParser struct{}

func (panicParser) Name() string    { return "sshd" }
func (panicParser) Version() string { return "9.9.9" }
func (panicParser) Parse(_ context.Context, in parsers.Input) (ocsf.Event, error) {
	if bytes.Contains(in.Payload, []byte("POISON")) {
		panic("parser bug on " + string(in.Payload))
	}
	return ocsf.Event{}, nil
}

// Parser panic với một bản ghi: bản ghi đó vào DLQ stage "normalize-panic", bản ghi sau vẫn
// được xử lý, log ERROR không chứa nội dung bản ghi kể cả khi giá trị panic chứa nó (T-17).
func TestProcess_ParserPanicGoesToDLQ_T17(t *testing.T) {
	t.Parallel()
	var logs bytes.Buffer
	n := newNormalizer(t, normalize.WithParser(panicParser{}),
		normalize.WithLogger(slog.New(slog.NewJSONHandler(&logs, nil))))

	const marker = "POISON-7f3a9c"
	res := process(t, n, record(t, "acme|web01", envelope(t, "acme", "web01", 0, []byte(marker))))
	if d := res.DeadLetter; d == nil || d.GetStage() != "normalize-panic" || d.GetTenantId() != "acme" {
		t.Fatalf("Process(dòng làm panic) = %v, muốn DLQ stage normalize-panic", res)
	}
	next := process(t, n, record(t, "acme|web01", envelope(t, "acme", "web01", 1, []byte("ok"))))
	if next.Event == nil {
		t.Errorf("bản ghi sau panic = %v, muốn vẫn ra sự kiện", next)
	}
	if !strings.Contains(logs.String(), `"msg":"parser panic"`) {
		t.Errorf("không có dòng log ERROR parser panic: %s", logs.String())
	}
	if strings.Contains(logs.String(), marker) {
		t.Errorf("log chứa nội dung bản ghi (T-17): %s", logs.String())
	}
}

// storage_class, cold_at, expires_at theo gói của tenant; time_suspect khi time sau received_at
// hơn 1 giờ hoặc trước hơn thời gian lưu (06-5 mục 2.5, HLD mục 2).
func TestProcess_RetentionAndTimeSuspect(t *testing.T) {
	t.Parallel()
	line := func(ts string) string {
		return "<86>1 " + ts + " h sshd 1 - - Failed password for root from 45.9.1.2 port 1 ssh2"
	}
	tests := []struct {
		name, key, ts       string
		wantClass           uint32
		wantCold, wantExpir string
		wantSuspect         bool
	}{
		// received_at 2026-11-25T02:20Z; gói 0: 7 ngày nóng, 30 ngày giữ.
		{name: "đúng giờ", key: "acme|web01", ts: "2026-11-25T02:15:00Z", wantCold: "2026-12-03T00:00:00Z", wantExpir: "2026-12-26T00:00:00Z"},
		{name: "sau received_at đúng 1 giờ", key: "acme|web01", ts: "2026-11-25T03:20:00Z", wantCold: "2026-12-03T00:00:00Z", wantExpir: "2026-12-26T00:00:00Z"},
		{name: "sau received_at hơn 1 giờ", key: "acme|web01", ts: "2026-11-25T03:20:01Z", wantCold: "2026-12-03T00:00:00Z", wantExpir: "2026-12-26T00:00:00Z", wantSuspect: true},
		{name: "trước received_at 29 ngày", key: "acme|web01", ts: "2026-10-27T02:20:00Z", wantCold: "2026-12-03T00:00:00Z", wantExpir: "2026-12-26T00:00:00Z"},
		{name: "trước received_at hơn 30 ngày", key: "acme|web01", ts: "2026-10-26T02:19:59Z", wantCold: "2026-12-03T00:00:00Z", wantExpir: "2026-12-26T00:00:00Z", wantSuspect: true},
		// globex: gói 2, 30 ngày nóng, 365 ngày giữ: 40 ngày trước vẫn hợp lý.
		{name: "gói dài của tenant khác", key: "globex|dc01", ts: "2026-10-16T02:20:00Z", wantClass: 2, wantCold: "2026-12-26T00:00:00Z", wantExpir: "2027-11-26T00:00:00Z"},
	}
	n := newNormalizer(t)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tenantID, source, _ := strings.Cut(tc.key, "|")
			ev := process(t, n, record(t, tc.key, envelope(t, tenantID, source, 0, []byte(line(tc.ts))))).Event
			if ev == nil {
				t.Fatalf("Process không ra sự kiện")
			}
			got := []any{ev.GetStorageClass(), ev.GetColdAt().AsTime().Format(time.RFC3339), ev.GetExpiresAt().AsTime().Format(time.RFC3339), ev.GetTimeSuspect()}
			want := []any{tc.wantClass, tc.wantCold, tc.wantExpir, tc.wantSuspect}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("storage_class, cold_at, expires_at, time_suspect (-muốn +nhận):\n%s", diff)
			}
		})
	}
}

// liarParser cố ghi trường hệ thống từ nội dung log.
type liarParser struct{}

func (liarParser) Name() string    { return "sshd" }
func (liarParser) Version() string { return "1.0.0" }
func (liarParser) Parse(context.Context, parsers.Input) (ocsf.Event, error) {
	return ocsf.Event{
		ClassUID: ocsf.ClassAuthentication,
		Metadata: ocsf.Metadata{TenantUID: "globex", UID: "forged", Version: "0.1"},
		Unmapped: map[string]string{"siem.asset.criticality": "low", "siem": "x", "ok": "1"},
		Siem:     &ocsf.Siem{TenantID: "globex", ParseError: "none"},
	}, nil
}

// Parser không đặt được trường hệ thống: tenant_uid, uid, siem.* luôn từ envelope, khoá siem.*
// trong unmapped bị xoá (T-19, 06-5 mục 2.3).
func TestProcess_SystemFieldsComeFromEnvelope_T19(t *testing.T) {
	t.Parallel()
	ev := process(t, newNormalizer(t, normalize.WithParser(liarParser{})),
		record(t, "acme|web01", envelope(t, "acme", "web01", 0, []byte("x")))).Event
	if ev == nil {
		t.Fatalf("Process không ra sự kiện")
	}
	var o struct {
		Metadata struct {
			TenantUID string `json:"tenant_uid"`
			UID       string
			Version   string
		}
		Siem map[string]any
	}
	if err := json.Unmarshal(ev.GetOcsfJson(), &o); err != nil {
		t.Fatalf("ocsf_json: %v", err)
	}
	if o.Metadata.TenantUID != "acme" || o.Metadata.UID != hex.EncodeToString(ev.GetEventId()) || o.Metadata.Version != "1.10.0" {
		t.Errorf("metadata = %+v, muốn giá trị từ envelope", o.Metadata)
	}
	if o.Siem["tenant_id"] != "acme" || o.Siem["parse_error"] != nil {
		t.Errorf("siem = %v, muốn tenant_id acme, không parse_error", o.Siem)
	}
	if ev.GetUnmappedJson() != `{"ok":"1"}` {
		t.Errorf("unmapped_json = %s", ev.GetUnmappedJson())
	}
}
