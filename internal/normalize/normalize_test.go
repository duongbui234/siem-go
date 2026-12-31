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
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/duongbui234/siem-go/content"
	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/normalize/decl"
	"github.com/duongbui234/siem-go/internal/normalize/ocsf"
	"github.com/duongbui234/siem-go/internal/normalize/parsers"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: Normalizer.Process, hàm thuần từ một bản ghi ingest.raw tới đúng một đầu ra
// (spec Phase 1, Testing Decisions tầng 3: golden parser sshd và Base Event khi lỗi).

var update = flag.Bool("update", false, "ghi lại testdata/*.golden.json từ đầu ra hiện tại")

// receivedAt là lúc gateway nhận mọi bản ghi mẫu.
var receivedAt = time.Date(2026, 11, 25, 2, 20, 0, 0, time.UTC)

func newNormalizer(t testing.TB, opts ...normalize.Option) *normalize.Normalizer {
	t.Helper()
	return normalize.NewNormalizer(normalize.NewSources(newFakeTable(t)), testkit.InstallGate(), opts...)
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

// envelope dựng RawRecord như cửa nhận ghi cho kênh syslog TLS.
func envelope(t testing.TB, sourceID string, idx uint64, payload []byte) *ingestv1.RawRecord {
	t.Helper()
	const conn = "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b"
	id := ids.SyslogEventID(testkit.InstallID, sourceID, conn, idx)
	return &ingestv1.RawRecord{
		EnvelopeVersion: 1,
		EventId:         id[:],
		SourceId:        sourceID,
		Channel:         ingestv1.Channel_CHANNEL_SYSLOG_TLS,
		ReceivedAt:      timestamppb.New(receivedAt),
		ConnectionId:    conn,
		RecordIndex:     idx,
		Payload:         payload,
		InstallId:       testkit.InstallID[:],
		SourceAuth:      ingestv1.SourceAuth_SOURCE_AUTH_MTLS,
	}
}

// record gói env thành một bản ghi ingest.raw không khoá, như cửa nhận ghi.
func record(t testing.TB, env *ingestv1.RawRecord) normalize.Record {
	t.Helper()
	b, err := proto.Marshal(env)
	if err != nil {
		t.Fatalf("proto.Marshal: %v", err)
	}
	return normalize.Record{Topic: "ingest.raw", TopicID: [16]byte{0x1d}, Partition: 3, Offset: 42, Value: b}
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
		ExpiresAt:    ev.GetExpiresAt().AsTime().Format(time.RFC3339),
	}
	if ip := ev.GetColumns().GetSrcIp(); len(ip) == 16 {
		v.SrcIP = netip.AddrFrom16([16]byte(ip)).String()
	}
	return v
}

// TestDecl_SshdGolden: 23 dòng sshd mẫu (RFC 5424 và 3164 có và không có PRI, giờ RFC 3339 của rsyslog, MSG trần, đủ dạng
// Accepted, Failed, Invalid user, IPv6, NILVALUE, năm của RFC 3164, lệch thời gian, dòng không phải
// xác thực, dòng hỏng) thành OCSF đúng golden.
// Golden đã được đối chiếu tay với mapping OCSF của parser; đổi mapping thì tăng phiên bản parser
// và chạy lại với -update trong cùng commit.
func TestDecl_SshdGolden(t *testing.T) {
	t.Parallel()
	in, err := os.ReadFile(filepath.Join("testdata", "sshd.in"))
	if err != nil {
		t.Fatalf("đọc testdata: %v", err)
	}
	n := newNormalizer(t)
	var got []view
	for i, line := range bytes.Split(bytes.TrimSuffix(in, []byte("\n")), []byte("\n")) {
		res := process(t, n, record(t, envelope(t, "web01", uint64(i), line)))
		if res.Event == nil {
			t.Fatalf("dòng %d: Process = DLQ %v, muốn sự kiện", i+1, res.DeadLetter)
		}
		got = append(got, viewOf(t, res.Event))
	}
	if len(got) != 23 {
		t.Fatalf("testdata có %d dòng, muốn 23", len(got))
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

// Dòng sshd Failed: mapping OCSF kiểm bằng giá trị viết tay, độc lập với golden.
// siem.source_id lấy từ envelope dù STRUCTURED-DATA của dòng khai nguồn khác (T-01, T-19).
func TestProcess_SSHDFailedPassword(t *testing.T) {
	t.Parallel()
	line := `<86>1 2026-11-25T09:15:02.123+07:00 acme-bastion-01 sshd 2211 - [siem@32473 source="db-01"] Failed password for root from 45.9.1.2 port 51234 ssh2`
	res := process(t, newNormalizer(t), record(t, envelope(t, "web01", 0, []byte(line))))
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
			Version string
			UID     string
			Product struct{ Name string }
		}
		Siem struct {
			SourceID string `json:"source_id"`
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
	if o.Metadata.Version != "1.10.0" || o.Metadata.UID != hex.EncodeToString(ev.GetEventId()) || o.Metadata.Product.Name != "OpenSSH" {
		t.Errorf("metadata = %+v, muốn version 1.10.0, uid = event_id hex", o.Metadata)
	}
	if o.Siem.SourceID != "web01" || ev.GetSourceId() != "web01" {
		t.Errorf("source_id = %q, %q; muốn web01 của kết nối", o.Siem.SourceID, ev.GetSourceId())
	}
	// Dòng gốc và phần chưa hiểu đi bằng trường riêng, không nằm thêm lần nữa trong ocsf_json.
	if string(ev.GetRawData()) != line || ev.GetUnmappedJson() != `{"ssh_version":"ssh2"}` {
		t.Errorf("raw_data, unmapped_json = %q, %s; muốn dòng gốc và ssh_version ssh2", ev.GetRawData(), ev.GetUnmappedJson())
	}
	if o.RawData != nil || o.Unmapped != nil {
		t.Errorf("ocsf_json còn raw_data hay unmapped: %s", ev.GetOcsfJson())
	}
	if ev.GetOcsfVersion() != "1.10.0" || ev.GetParser() != "sshd" {
		t.Errorf("envelope = ocsf %q, parser %q", ev.GetOcsfVersion(), ev.GetParser())
	}
	if c := ev.GetColumns(); c.GetUserName() != "root" || c.GetSrcPort() != 51234 ||
		!bytes.Equal(c.GetSrcIp(), netip.MustParseAddr("::ffff:45.9.1.2").AsSlice()) {
		t.Errorf("cột trích = %v, muốn root, ::ffff:45.9.1.2, 51234", c)
	}
}

// Bản ghi không parse được vẫn thành sự kiện: Base Event class 0 có siem.parse_error, raw_data
// giữ nguyên văn. Không bản ghi nào biến mất vì parser kém. Dòng đọc được mà chưa có lớp OCSF cũng là Base Event, nhưng
// không có parse_error (ADR-0050).
func TestProcess_BaseEvent(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, source, payload string
		wantError, wantParser string
		wantHost              string
	}{
		{name: "dòng không có header syslog", source: "web01", payload: "garbage \x00\xff not syslog", wantError: "syntax", wantParser: "sshd"},
		{
			name: "header đọc được, MSG parser không hiểu", source: "web01",
			payload:   "<86>1 2026-11-25T02:15:15Z acme-bastion-01 sshd 1 - - Login failed for deploy",
			wantError: "syntax", wantParser: "sshd", wantHost: "acme-bastion-01",
		},
		{
			name: "dòng sshd không phải đăng nhập là đọc được, chưa có lớp", source: "web01",
			payload:    "<86>1 2026-11-25T02:15:15Z acme-bastion-01 sshd 1 - - Disconnected from user deploy 10.0.1.5 port 51514",
			wantParser: "sshd", wantHost: "acme-bastion-01",
		},
		{name: "nguồn chưa có parser (auto chưa hỗ trợ ở Phase 1)", source: "nop", payload: "<86>1 - h a - - - x", wantError: "no_parser"},
		{name: "syslog5424 thuần thành Base Event không lỗi", source: "plain", payload: "<86>1 2026-11-25T02:15:15Z web-9 nginx 7 - - GET /", wantParser: "syslog5424", wantHost: "web-9"},
		{name: "syslog5424 gặp dòng 3164", source: "plain", payload: "<86>Nov 25 09:15:16 h sshd[2]: x", wantError: "syntax", wantParser: "syslog5424"},
		{name: "syslog3164 thuần", source: "legacy", payload: "<86>Nov 25 09:15:16 h-3164 cron[2]: x", wantParser: "syslog3164", wantHost: "h-3164"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := process(t, newNormalizer(t), record(t, envelope(t, tc.source, 0, []byte(tc.payload))))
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
	f.Add(uint8(3), []byte("{\"message\":\"Failed password for \xff from 1.2.3.4 port 22 ssh2\",\"k\xfe\":\"v\xfd\",\"a\":{\"b\":1}}"))
	f.Add(uint8(3), []byte(`{"log":"2026-11-25T02:15:15Z h sshd[1]: x","siem.source_id":"db-01"}`))
	n := newNormalizer(f)
	f.Fuzz(func(t *testing.T, src uint8, payload []byte) {
		// src chọn nguồn và cả kênh: nửa sau đi qua HTTP, nơi vỏ JSON được bóc.
		source := sources[int(src)%len(sources)]
		env := envelope(t, source, 0, payload)
		if int(src)%(2*len(sources)) >= len(sources) {
			env.Channel = ingestv1.Channel_CHANNEL_HTTP
		}
		res := process(t, n, record(t, env))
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

// TestDecl_SshdEmptyUser: kẻ dò gửi tên rỗng, OpenSSH ghi hai dấu cách liền. Sự kiện vẫn phải có đối tượng user (tên
// rỗng) như bản viết bằng Go đã xoá; golden 23 dòng không có dòng nào như vậy.
func TestDecl_SshdEmptyUser(t *testing.T) {
	t.Parallel()
	for _, line := range []string{
		"Failed password for invalid user  from 45.9.1.2 port 51234 ssh2",
		"Invalid user  from 45.9.1.2 port 51234",
	} {
		res := process(t, newNormalizer(t), record(t, envelope(t, "web01", 0, []byte(line))))
		if got := string(res.Event.GetOcsfJson()); !strings.Contains(got, `"user":{"name":""}`) || res.Event.GetClassUid() != 3002 {
			t.Errorf("Process(%q) = %s", line, got)
		}
	}
}

// FuzzDeclRun_T09: dòng bất kỳ đi qua parser khai báo không làm nó panic (panic thì ra DeadLetter) và không ra sự kiện
// quá trần một bản ghi Kafka. Chạy qua Process để cả phần header, ca, và đổi kiểu cùng được thử.
func FuzzDeclRun_T09(f *testing.F) {
	in, err := os.ReadFile(filepath.Join("testdata", "sshd.in"))
	if err != nil {
		f.Fatalf("đọc testdata: %v", err)
	}
	for line := range bytes.SplitSeq(in, []byte("\n")) {
		f.Add(line)
	}
	f.Add([]byte("Failed password for " + strings.Repeat("a", 256<<10) + " from 1.2.3.4 port 22 ssh2"))
	n := newNormalizer(f)
	f.Fuzz(func(t *testing.T, payload []byte) {
		res := process(t, n, record(t, envelope(t, "web01", 0, payload)))
		if res.Event == nil {
			t.Fatalf("Process(%q) = DLQ %v", payload, res.DeadLetter)
		}
		if size := proto.Size(res.Event); size > 900_000 { // maxEventBytes của gói
			t.Fatalf("event is %d bytes", size)
		}
	})
}

// BenchmarkProcess_Sshd đo cả Normalizer.Process của một dòng sshd khớp và một dòng không khớp: số mà F-05 so khi bộ
// chạy parser đổi (LLD 11 mục 3.0).
func BenchmarkProcess_Sshd(b *testing.B) {
	lines := map[string]string{
		"failed": "<86>1 2026-11-25T09:15:02.123456+07:00 acme-bastion-01 sshd 2211 sshd - Failed password for invalid user admin from 45.9.1.2 port 51234 ssh2",
		"other":  "<86>1 2026-11-25T02:15:15Z acme-bastion-01 sshd 2217 - - pam_unix(sshd:session): session opened for user deploy(uid=1001) by (uid=0)",
	}
	n := newNormalizer(b)
	for name, line := range lines {
		b.Run(name, func(b *testing.B) {
			r := record(b, envelope(b, "web01", 0, []byte(line)))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := n.Process(b.Context(), r); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// Bản ghi không tin được envelope vào DLQ stage "normalize", giữ nguyên khoá và giá trị để
// phát lại; lý do là chuỗi cố định, không chứa nội dung bản ghi (T-17).
func TestProcess_DeadLetter(t *testing.T) {
	t.Parallel()
	short := envelope(t, "web01", 0, []byte("x"))
	short.EventId = short.EventId[:8]
	tests := []struct {
		name      string
		rec       normalize.Record
		wantError string
	}{
		// Khoá lạ không được đọc, nhưng phải được giữ nguyên trong thư lỗi.
		{name: "envelope không giải mã được", rec: normalize.Record{Key: []byte("khoá cũ"), Value: []byte{0xff, 0xff, 0xff}}, wantError: "decode envelope"},
		{name: "event_id không đủ 16 byte", rec: record(t, short), wantError: "invalid event id"},
		// Cửa nhận luôn đặt tên nguồn từ danh tính kết nối, nên rỗng là envelope hỏng, không phải nguồn lạ.
		{name: "không có nguồn", rec: record(t, envelope(t, "", 0, []byte("x"))), wantError: "missing source id"},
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
			if d.GetStage() != "normalize" || d.GetError() != tc.wantError {
				t.Errorf("stage, error = %q, %q; muốn normalize, %q", d.GetStage(), d.GetError(), tc.wantError)
			}
			if !bytes.Equal(d.GetKey(), tc.rec.Key) || !bytes.Equal(d.GetValue(), tc.rec.Value) {
				t.Errorf("DeadLetter không giữ nguyên khoá, giá trị gốc")
			}
			if !bytes.Equal(d.GetSourceTopicId(), tc.rec.TopicID[:]) {
				t.Errorf("source_topic_id = %x, muốn %x", d.GetSourceTopicId(), tc.rec.TopicID)
			}
			if d.GetSourcePartition() != tc.rec.Partition || d.GetSourceOffset() != tc.rec.Offset || !d.GetFailedAt().AsTime().Equal(failedAt) {
				t.Errorf("toạ độ = %d/%d lúc %v, muốn %d/%d lúc %v", d.GetSourcePartition(), d.GetSourceOffset(), d.GetFailedAt().AsTime(), tc.rec.Partition, tc.rec.Offset, failedAt)
			}
		})
	}
}

// TestNormalize_OversizedEvent_INV04: dòng không quá 256 KiB vẫn có thể thành sự kiện quá 1 MiB, vì
// parser chép byte của dòng vào trường JSON và mỗi byte điều khiển thành sáu ký tự \u0001. Sự kiện đó
// phải thành Base Event "too_big" giữ nguyên dòng gốc, đủ nhỏ để Kafka nhận, thay vì bị từ chối rồi
// chỉ còn trong topic lỗi không nội dung (INV-04). Dòng toàn byte 0x01 mà parser không chép gì thì sự
// kiện không phình: nó là lỗi cú pháp như mọi dòng lạ.
func TestNormalize_OversizedEvent_INV04(t *testing.T) {
	t.Parallel()
	const lineBytes = 256 << 10
	// fill đệm byte 0x01 vào giữa head và tail cho dòng dài đúng trần.
	fill := func(head, tail string) []byte {
		return []byte(head + strings.Repeat("\x01", lineBytes-len(head)-len(tail)) + tail)
	}
	tests := []struct {
		name    string
		source  string
		payload []byte
		parser  string
		want    string
	}{
		{
			name: "tên đăng nhập toàn byte điều khiển", source: "web01", parser: "sshd", want: "too_big",
			payload: fill("<86>1 2026-11-25T02:15:00Z web01 sshd - - - Failed password for ", " from 45.9.1.2 port 4022 ssh2"),
		},
		{
			name: "tên máy toàn byte điều khiển", source: "plain", parser: "syslog5424", want: "too_big",
			payload: fill("<86>1 2026-11-25T02:15:00Z ", " app - - - x"),
		},
		{
			name: "cả dòng là byte điều khiển", source: "web01", parser: "sshd", want: "syntax",
			payload: bytes.Repeat([]byte{1}, lineBytes),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			reg := prometheus.NewRegistry()
			m, err := normalize.NewMetrics(reg)
			if err != nil {
				t.Fatalf("NewMetrics: %v", err)
			}
			env := envelope(t, tt.source, 0, tt.payload)
			ev := process(t, newNormalizer(t, normalize.WithMetrics(m)), record(t, env)).Event
			if ev == nil {
				t.Fatal("Process không ra sự kiện")
			}
			if ev.GetParseError() != tt.want || ev.GetClassUid() != 0 || ev.GetParser() != tt.parser {
				t.Errorf("parse_error %q, class %d, parser %q; muốn %q, 0, %q",
					ev.GetParseError(), ev.GetClassUid(), ev.GetParser(), tt.want, tt.parser)
			}
			if size := proto.Size(ev); size > 900_000 {
				t.Errorf("sự kiện %d byte, muốn không quá 900000", size)
			}
			if !bytes.Equal(ev.GetRawData(), tt.payload) || !bytes.Equal(ev.GetEventId(), env.GetEventId()) || ev.GetSourceId() != tt.source {
				t.Errorf("dòng gốc (%d byte), event_id %x hay nguồn %q không còn nguyên", len(ev.GetRawData()), ev.GetEventId(), ev.GetSourceId())
			}
			if c := ev.GetColumns(); c.GetUserName() != "" || c.GetDeviceHostname() != "" || ev.GetUnmappedJson() != "" {
				t.Errorf("còn phần đã phân tích: user %d byte, máy %d byte, unmapped %d byte",
					len(c.GetUserName()), len(c.GetDeviceHostname()), len(ev.GetUnmappedJson()))
			}
			// Đúng một bản ghi vào, đúng một lần đếm: lần dựng đầu không được tính riêng.
			if got := counterValue(t, reg, "siem_normalize_parse_errors_total"); got != 1 {
				t.Errorf("siem_normalize_parse_errors_total = %v, muốn 1", got)
			}
			if got := counterValue(t, reg, "siem_normalize_records_total"); got != 1 {
				t.Errorf("siem_normalize_records_total = %v, muốn 1", got)
			}
		})
	}
}

// TestParseErrors_LabelsAreBounded_T17: số chuỗi của hai số đo chỉ theo số nguồn trong bảng. Nghìn tên lạ trong bản ghi, từ một cấu hình sai hay một bản ghi giả, dồn vào đúng một nhãn, và không tên nào trong số đó ra /metrics.
func TestParseErrors_LabelsAreBounded_T17(t *testing.T) {
	t.Parallel()
	reg := prometheus.NewRegistry()
	m, err := normalize.NewMetrics(reg)
	if err != nil {
		t.Fatal(err)
	}
	n := newNormalizer(t, normalize.WithMetrics(m))
	for i := range uint64(1000) {
		process(t, n, record(t, envelope(t, "la-"+strconv.FormatUint(i, 10), i, []byte("x"))))
	}
	process(t, n, record(t, envelope(t, "web01", 0, []byte("không phải sshd"))))
	process(t, n, normalize.Record{Topic: "ingest.raw", Value: []byte("không phải protobuf")})

	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]float64{}
	for _, f := range families {
		if name := f.GetName(); name != "siem_normalize_records_total" && name != "siem_normalize_parse_errors_total" {
			continue
		}
		for _, metric := range f.GetMetric() {
			key := strings.TrimPrefix(f.GetName(), "siem_normalize_")
			for _, l := range metric.GetLabel() {
				key += " " + l.GetName() + "=" + l.GetValue()
			}
			got[key] = metric.GetCounter().GetValue()
		}
	}
	want := map[string]float64{
		"records_total result=base_event source=_unknown":                1000,
		"records_total result=dlq source=_unknown":                       1,
		"records_total result=base_event source=web01":                   1,
		"parse_errors_total kind=unknown_source parser= source=_unknown": 1000,
		"parse_errors_total kind=syntax parser=sshd source=web01":        1,
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("các chuỗi số đo (-muốn +được):\n%s", diff)
	}
}

// panicParser mô phỏng parser có lỗi lập trình gặp một dòng lạ.
type panicParser struct{}

func (panicParser) Name() string           { return "sshd" }
func (panicParser) Version() string        { return "9.9.9" }
func (panicParser) Format() parsers.Format { return parsers.Text }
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
	res := process(t, n, record(t, envelope(t, "web01", 0, []byte(marker))))
	if d := res.DeadLetter; d == nil || d.GetStage() != "normalize-panic" {
		t.Fatalf("Process(dòng làm panic) = %v, muốn DLQ stage normalize-panic", res)
	}
	next := process(t, n, record(t, envelope(t, "web01", 1, []byte("ok"))))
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

// Lớp thời hạn của nguồn quyết định storage_class và expires_at; mốc tính từ lúc nhận, không từ giờ
// trong log, nên log cũ không bị xoá sớm.
func TestProcess_Retention(t *testing.T) {
	t.Parallel()
	line := []byte("<86>1 2026-10-16T02:20:00Z h sshd 1 - - Failed password for root from 45.9.1.2 port 1 ssh2")
	tests := []struct {
		name, source string
		wantClass    uint32
		wantExpire   string
	}{
		// received_at 2026-11-25T02:20Z; lớp 0 giữ 30 ngày, lớp 2 của dc01 giữ 365 ngày.
		{name: "lớp 30 ngày", source: "web01", wantExpire: "2026-12-26T00:00:00Z"},
		{name: "lớp 365 ngày", source: "dc01", wantClass: 2, wantExpire: "2027-11-26T00:00:00Z"},
	}
	n := newNormalizer(t)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ev := process(t, n, record(t, envelope(t, tc.source, 0, line))).Event
			if ev == nil {
				t.Fatalf("Process không ra sự kiện")
			}
			got := []any{ev.GetStorageClass(), ev.GetExpiresAt().AsTime().Format(time.RFC3339)}
			if diff := cmp.Diff([]any{tc.wantClass, tc.wantExpire}, got); diff != "" {
				t.Errorf("storage_class, expires_at (-muốn +nhận):\n%s", diff)
			}
		})
	}
}

// TestNormalize_WrongClock_T28: giờ trong log được dùng khi nằm từ 365 ngày trước tới 15 phút sau lúc
// nhận, tính cả hai mốc. Ngoài khoảng thì time là lúc nhận, sự kiện mang time_suspect và giữ giờ gốc ở
// metadata.original_time: máy sai đồng hồ không đẩy được log ra khỏi cửa sổ đang xét (T-28). Sáu ca
// là ba điểm quanh mỗi mốc, cách nhau 1 mili giây, độ mịn của time trong OCSF.
func TestNormalize_WrongClock_T28(t *testing.T) {
	t.Parallel()
	const future, past = 15 * time.Minute, -365 * 24 * time.Hour
	tests := []struct {
		name    string
		offset  time.Duration
		suspect bool
	}{
		{name: "15 phút trừ 1 ms", offset: future - time.Millisecond},
		{name: "đúng 15 phút", offset: future},
		{name: "15 phút và 1 ms", offset: future + time.Millisecond, suspect: true},
		{name: "365 ngày trừ 1 ms", offset: past + time.Millisecond},
		{name: "đúng 365 ngày", offset: past},
		{name: "365 ngày và 1 ms", offset: past - time.Millisecond, suspect: true},
	}
	n := newNormalizer(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			logged := receivedAt.Add(tt.offset)
			line := "<86>1 " + logged.Format("2006-01-02T15:04:05.000Z07:00") + " h app - - - x"
			ev := process(t, n, record(t, envelope(t, "plain", 0, []byte(line)))).Event
			if ev == nil {
				t.Fatal("Process không ra sự kiện")
			}
			wantTime, wantOriginal := logged, ""
			if tt.suspect {
				wantTime, wantOriginal = receivedAt, logged.Format(time.RFC3339Nano)
			}
			var o struct {
				Metadata struct {
					OriginalTime string `json:"original_time"`
				}
				Siem struct {
					TimeSuspect bool `json:"time_suspect"`
				}
			}
			if err := json.Unmarshal(ev.GetOcsfJson(), &o); err != nil {
				t.Fatalf("ocsf_json: %v", err)
			}
			if !ev.GetTime().AsTime().Equal(wantTime) || ev.GetTimeSuspect() != tt.suspect || o.Siem.TimeSuspect != tt.suspect {
				t.Errorf("time %v, time_suspect %v/%v; muốn %v, %v", ev.GetTime().AsTime(), ev.GetTimeSuspect(), o.Siem.TimeSuspect, wantTime, tt.suspect)
			}
			if o.Metadata.OriginalTime != wantOriginal {
				t.Errorf("original_time = %q, muốn %q", o.Metadata.OriginalTime, wantOriginal)
			}
		})
	}
}

// TestNormalize_WrongClock_ClassZero_T28: ca lớp 0 đặt giờ của thiết bị (ADR-0065) đi qua đúng hàng rào T-28 như giờ
// của header: cảnh báo IDS của Suricata mang giờ timestamp khi nằm trong khoảng, giờ nhận kèm time_suspect khi ngoài, và
// timestamp không đọc được thì dòng mang parse_error = syntax cùng giờ header, không im lặng lấy giờ nhận.
func TestNormalize_WrongClock_ClassZero_T28(t *testing.T) {
	t.Parallel()
	source, err := content.Parsers.ReadFile("parsers/suricata.yaml")
	if err != nil {
		t.Fatal(err)
	}
	program, err := decl.Compile(source)
	if err != nil {
		t.Fatal(err)
	}
	n := newNormalizer(t, normalize.WithParser(renamed{Program: program, name: "syslog5424"}))
	header := receivedAt.Add(-time.Hour)
	line := func(timestamp string) []byte {
		return []byte("<174>1 " + header.Format("2006-01-02T15:04:05.000Z07:00") + " ids01 suricata - - - " +
			`{"timestamp":"` + timestamp + `","event_type":"alert","src_ip":"10.1.1.25","alert":{"signature_id":1}}`)
	}
	const future = 15 * time.Minute
	tests := []struct {
		name, timestamp string
		want            time.Time
		suspect         bool
		parseError      string
	}{
		{name: "trong khoảng", timestamp: receivedAt.Add(-2 * time.Hour).Format(time.RFC3339Nano), want: receivedAt.Add(-2 * time.Hour)},
		{name: "nạp bù ba tháng", timestamp: receivedAt.AddDate(0, -3, 0).Format(time.RFC3339Nano), want: receivedAt.AddDate(0, -3, 0)},
		{name: "tương lai xa", timestamp: receivedAt.Add(future + time.Millisecond).Format(time.RFC3339Nano), want: receivedAt, suspect: true},
		{name: "cũ hơn một năm", timestamp: receivedAt.AddDate(-2, 0, 0).Format(time.RFC3339Nano), want: receivedAt, suspect: true},
		{name: "không đọc được", timestamp: "hôm qua", want: header, parseError: normalize.ParseErrorSyntax},
	}
	var offset uint64 // vị trí của bản ghi Kafka, mỗi ca một vị trí để event_id khác nhau
	for _, tt := range tests {
		offset++
		at := offset
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ev := process(t, n, record(t, envelope(t, "plain", at, line(tt.timestamp)))).Event
			if ev == nil {
				t.Fatal("Process không ra sự kiện")
			}
			if ev.GetClassUid() != 0 || !ev.GetTime().AsTime().Equal(tt.want) || ev.GetTimeSuspect() != tt.suspect || ev.GetParseError() != tt.parseError {
				t.Errorf("lớp %d, time %v, suspect %v, parse_error %q; muốn 0, %v, %v, %q", ev.GetClassUid(),
					ev.GetTime().AsTime(), ev.GetTimeSuspect(), ev.GetParseError(), tt.want, tt.suspect, tt.parseError)
			}
		})
	}
}

// liarParser cố ghi trường hệ thống từ nội dung log.
type liarParser struct{}

func (liarParser) Name() string           { return "sshd" }
func (liarParser) Version() string        { return "1.0.0" }
func (liarParser) Format() parsers.Format { return parsers.Text }
func (liarParser) Parse(context.Context, parsers.Input) (ocsf.Event, error) {
	return ocsf.Event{
		ClassUID: ocsf.ClassAuthentication,
		Metadata: ocsf.Metadata{UID: "forged", Version: "0.1"},
		Unmapped: map[string]string{"siem.asset.criticality": "low", "siem": "x", "ok": "1"},
		Siem:     &ocsf.Siem{SourceID: "db-01", ParseError: "none"},
	}, nil
}

// Parser không đặt được trường hệ thống: uid, siem.* luôn từ envelope, khoá siem.*
// trong unmapped bị xoá (T-19).
func TestProcess_SystemFieldsComeFromEnvelope_T19(t *testing.T) {
	t.Parallel()
	ev := process(t, newNormalizer(t, normalize.WithParser(liarParser{})),
		record(t, envelope(t, "web01", 0, []byte("x")))).Event
	if ev == nil {
		t.Fatalf("Process không ra sự kiện")
	}
	var o struct {
		Metadata struct {
			UID     string
			Version string
		}
		Siem map[string]any
	}
	if err := json.Unmarshal(ev.GetOcsfJson(), &o); err != nil {
		t.Fatalf("ocsf_json: %v", err)
	}
	if o.Metadata.UID != hex.EncodeToString(ev.GetEventId()) || o.Metadata.Version != "1.10.0" {
		t.Errorf("metadata = %+v, muốn giá trị từ envelope", o.Metadata)
	}
	if o.Siem["source_id"] != "web01" || o.Siem["parse_error"] != nil {
		t.Errorf("siem = %v, muốn source_id web01, không parse_error", o.Siem)
	}
	if ev.GetUnmappedJson() != `{"ok":"1"}` {
		t.Errorf("unmapped_json = %s", ev.GetUnmappedJson())
	}
}

// thinned là parser khai báo bỏ dòng "health" và giữ một trong bốn dòng "noisy".
const thinned = `id: thinned
version: 1.0.0
author: test
license: MIT
read: [syslog]
cases:
  - name: health
    when: {field: msg, prefix: "health"}
    drop: true
  - name: noisy
    when: {field: msg, prefix: "noisy"}
    class: 3002
    activity: 1
    sample: {one_in: 4}
    set:
      user.name: {const: an}
`

// TestProcess_DropAndSample_INV11: dòng bị bỏ không ra đầu ra nào và nói lý do; bước sample chọn theo event_id nên đọc lại
// cùng bản ghi ra đúng lựa chọn cũ, và giữ quanh một phần tư.
func TestProcess_DropAndSample_INV11(t *testing.T) {
	t.Parallel()
	p, err := decl.Compile([]byte(thinned))
	if err != nil {
		t.Fatal(err)
	}
	// web01 khai parser sshd; thay parser cùng tên bằng bản khai báo trên.
	n := newNormalizer(t, normalize.WithParser(renamed{Program: p, name: "sshd"}))

	res := process(t, n, record(t, envelope(t, "web01", 1, []byte("health ok"))))
	if res.Event != nil || res.DeadLetter != nil || res.Skipped != normalize.SkipDropped || res.Source != "web01" {
		t.Fatalf("dòng drop = %+v", res)
	}

	const lines = 400
	choose := func() []bool {
		kept := make([]bool, lines)
		for i := range kept {
			res := process(t, n, record(t, envelope(t, "web01", uint64(i), []byte("noisy x"))))
			kept[i] = res.Event != nil
			if !kept[i] && res.Skipped != normalize.SkipSampled {
				t.Fatalf("dòng %d = %+v", i, res)
			}
		}
		return kept
	}
	first := choose()
	if !slices.Equal(first, choose()) {
		t.Error("đọc lại chọn khác")
	}
	count := 0
	for _, k := range first {
		if k {
			count++
		}
	}
	if count < lines/8 || count > lines/2 {
		t.Errorf("giữ %d trên %d dòng, muốn quanh một phần tư", count, lines)
	}
}

// renamed là một chương trình khai báo mang tên khác, để thay parser mà nguồn giả đang khai. Nhúng *decl.Program chứ không
// nhúng interface parsers.Parser: chỉ vậy Mask mới đi theo.
type renamed struct {
	*decl.Program
	name string
}

// Name trả tên thay.
func (r renamed) Name() string { return r.name }

// TestProcess_ParserMask_T39: bước mask của parser che trên dòng thô, nên raw_data, unmapped và Base Event đều là bản đã
// che, kể cả ở nguồn đã tắt việc che mật khẩu.
func TestProcess_ParserMask_T39(t *testing.T) {
	t.Parallel()
	p, err := decl.Compile([]byte(`id: cards
version: 1.0.0
author: test
license: MIT
read: [syslog]
mask: ['card=(\d+)']
cases:
  - name: pay
    when: {field: msg, regex: '^pay card=(?P<the>\S+)$'}
    class: 3002
    activity: 1
    set:
      unmapped.card: {from: the}
`))
	if err != nil {
		t.Fatal(err)
	}
	n := newNormalizer(t, normalize.WithParser(renamed{Program: p, name: "sshd"}))
	for i, tc := range []struct {
		source, line string
		class        uint32
	}{
		{"web01", "pay card=4111111111111111", 3002},
		{"web01", "refund card=4111111111111111 failed", 0},
		{"khong-che", "pay card=4111111111111111", 3002},
	} {
		res := process(t, n, record(t, envelope(t, tc.source, uint64(100+i), []byte(tc.line))))
		if res.Event == nil {
			t.Fatalf("%s: %+v", tc.line, res)
		}
		out, err := proto.Marshal(res.Event)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(out, []byte("4111111111111111")) || res.Event.GetClassUid() != tc.class {
			t.Errorf("%s ở %s: class %d, raw %s, ocsf %s", tc.line, tc.source, res.Event.GetClassUid(), res.Event.GetRawData(), res.Event.GetOcsfJson())
		}
		if !bytes.Contains(res.Event.GetOcsfJson(), []byte(`"masked":true`)) {
			t.Errorf("thiếu cờ siem.masked: %s", res.Event.GetOcsfJson())
		}
	}
}

// TestProcess_HTTPAndProcessColumns đi từ dòng thô tới cột lọc nhanh của kho: access log điền http_url, http_status, còn
// một lệnh sudo điền process_cmd_line. Cột rỗng thì sự kiện vẫn đúng mà câu http_response.code>=500 không bao giờ ra gì.
func TestProcess_HTTPAndProcessColumns(t *testing.T) {
	t.Parallel()
	shipped := func(id string) *decl.Program {
		src, err := content.Parsers.ReadFile("parsers/" + id + ".yaml")
		if err != nil {
			t.Fatal(err)
		}
		p, err := decl.Compile(src)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	// Nguồn giả web01 khai parser sshd, nên chương trình cần thử được đặt vào tên đó.
	run := func(parser, line string) *eventv1.NormalizedEvent {
		n := newNormalizer(t, normalize.WithParser(renamed{Program: shipped(parser), name: "sshd"}))
		res := process(t, n, record(t, envelope(t, "web01", 7, []byte(line))))
		if res.Event == nil {
			t.Fatalf("%s: %+v", line, res)
		}
		return res.Event
	}
	web := run("nginx", `45.9.1.2 - - [25/Nov/2026:09:15:02 +0700] "GET /a?x=1 HTTP/1.1" 503 10 "-" "curl/8.0"`)
	if c := web.GetColumns(); web.GetClassUid() != 4002 || web.GetTypeUid() != 400203 || c.GetHttpUrl() != "/a?x=1" || c.GetHttpStatus() != 503 {
		t.Errorf("nginx: class %d type %d url %q status %d", web.GetClassUid(), web.GetTypeUid(), c.GetHttpUrl(), c.GetHttpStatus())
	}
	cmd := run("linux-auth", `<85>Nov 25 09:15:00 web-01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/apt update`)
	if c := cmd.GetColumns(); cmd.GetClassUid() != 1007 || c.GetProcessCmdLine() != "/usr/bin/apt update" || c.GetDeviceHostname() != "web-01" || c.GetUserName() != "deploy" {
		t.Errorf("sudo: class %d cmd %q host %q user %q", cmd.GetClassUid(), c.GetProcessCmdLine(), c.GetDeviceHostname(), c.GetUserName())
	}
}
