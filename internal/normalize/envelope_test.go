package normalize_test

import (
	"bytes"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/normalize"
)

// Seam: Normalizer.Process với bản ghi có phần vỏ (RawRecord.attributes, envelope_time, envelope_error) mà cửa HEC và
// OTLP ghi (LLD 10 mục 3.9, ADR-0036). Dòng syslog có giờ và máy, còn bare là cùng lời đăng nhập mà không có gì ở đầu.
const (
	shellBare   = `Failed password for root from 45.9.1.2 port 4022 ssh2`
	shellHeader = `Nov 25 09:15:12 bastion sshd[811]: `
)

// shelled xử lý line như một bản ghi HEC của nguồn source, sau khi edit sửa phần vỏ, và trả sự kiện.
func shelled(t *testing.T, n *normalize.Normalizer, source, line string, edit func(*ingestv1.RawRecord)) *eventv1.NormalizedEvent {
	t.Helper()
	env := envelope(t, source, 0, []byte(line))
	env.Channel, env.SourceAuth = ingestv1.Channel_CHANNEL_SPLUNK_HEC, ingestv1.SourceAuth_SOURCE_AUTH_TOKEN
	if edit != nil {
		edit(env)
	}
	ev := process(t, n, record(t, env)).Event
	if ev == nil {
		t.Fatal("Process không ra sự kiện")
	}
	if string(ev.GetRawData()) != line || ev.GetSourceId() != source {
		t.Errorf("raw_data %q nguồn %q, muốn %q của %q", ev.GetRawData(), ev.GetSourceId(), line, source)
	}
	return ev
}

// TestNormalize_AttributesStayInUnmapped_INV03_T01: phần vỏ do bên gửi viết chỉ đọc được ở unmapped["envelope.<tên>"].
// Tên nào cũng không đổi được nguồn, máy, parser hay thời gian, kể cả tên trông như khoá hệ thống; vỏ đè khoá cùng tên
// của vỏ JSON trong payload, vì khoá kia còn nguyên trong raw_data mà thuộc tính thì không. Nguồn lạ vẫn giữ.
func TestNormalize_AttributesStayInUnmapped_INV03_T01(t *testing.T) {
	t.Parallel()
	attrs := map[string]string{"host": "forged", "source": "s", "index": "main", "siem.source_id": "other", "fields.user": "mallory"}
	shell := func(env *ingestv1.RawRecord) { env.Attributes = attrs }
	want := map[string]string{
		"envelope.host": "forged", "envelope.source": "s", "envelope.index": "main",
		"envelope.siem.source_id": "other", "envelope.fields.user": "mallory",
	}
	tests := []struct {
		name, source, line string
		host, user         string
		parseError         string
		extra              map[string]string
	}{
		{name: "parser đọc được", source: "web01", line: shellHeader + shellBare, host: "bastion", user: "root"},
		{name: "parser không đọc được", source: "web01", line: "xin chào", parseError: "syntax"},
		{name: "nguồn lạ", source: "ghost", line: shellHeader + shellBare, parseError: "unknown_source"},
		{
			name: "vỏ JSON trong payload trùng tên", source: "web01", line: `{"message":"` + shellBare + `","host":"wrapper","pod":"a"}`,
			user: "root", extra: map[string]string{"envelope.pod": "a"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ev := shelled(t, newNormalizer(t), tt.source, tt.line, shell)
			got := []string{ev.GetColumns().GetDeviceHostname(), ev.GetColumns().GetUserName(), ev.GetParseError()}
			if diff := cmp.Diff([]string{tt.host, tt.user, tt.parseError}, got); diff != "" {
				t.Errorf("máy, người dùng, parse_error (-muốn +nhận):\n%s", diff)
			}
			all := maps.Clone(want)
			maps.Copy(all, tt.extra)
			if diff := cmp.Diff(all, unmappedOf(t, ev)); diff != "" {
				t.Errorf("unmapped (-muốn +nhận):\n%s", diff)
			}
		})
	}
}

// TestNormalize_EnvelopeTime_T28: giờ ở phần vỏ chỉ dùng khi parser không tìm ra giờ trong log, và chịu cùng khoảng
// tin được như giờ trong log.
func TestNormalize_EnvelopeTime_T28(t *testing.T) {
	t.Parallel()
	shellTime := receivedAt.Add(-time.Hour)
	tests := []struct {
		name     string
		line     string
		envelope *timestamppb.Timestamp
		want     time.Time
		original string
	}{
		{name: "log không có giờ", line: shellBare, envelope: timestamppb.New(shellTime), want: shellTime},
		{name: "log có giờ thì giờ của log", line: shellHeader + shellBare, envelope: timestamppb.New(shellTime), want: time.Date(2026, 11, 25, 2, 15, 12, 0, time.UTC)},
		{name: "không có giờ nào", line: shellBare, want: receivedAt},
		{name: "dòng lạ vẫn dùng giờ của vỏ", line: "xin chào", envelope: timestamppb.New(shellTime), want: shellTime},
		{name: "giờ của vỏ ở tương lai", line: shellBare, envelope: timestamppb.New(receivedAt.Add(24 * time.Hour)), want: receivedAt, original: "2026-11-26T02:20:00Z"},
		{name: "giờ của vỏ hỏng", line: shellBare, envelope: &timestamppb.Timestamp{Seconds: 1, Nanos: -1}, want: receivedAt},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ev := shelled(t, newNormalizer(t), "web01", tt.line, func(env *ingestv1.RawRecord) { env.EnvelopeTime = tt.envelope })
			if got := ev.GetTime().AsTime(); !got.Equal(tt.want) {
				t.Errorf("time %s, muốn %s", got, tt.want)
			}
			original := ""
			if ev.GetTimeSuspect() {
				original = tt.original
				if !strings.Contains(string(ev.GetOcsfJson()), `"original_time":"`+tt.original+`"`) {
					t.Errorf("ocsf không giữ giờ đáng ngờ: %s", ev.GetOcsfJson())
				}
			}
			if ev.GetTimeSuspect() != (tt.original != "") || original != tt.original {
				t.Errorf("time_suspect %v, muốn %v", ev.GetTimeSuspect(), tt.original != "")
			}
		})
	}
}

// TestNormalize_EnvelopeError_INV04: phần vỏ hỏng không làm mất sự kiện. Sự kiện giữ phần parser đã đọc, mang
// parse_error "envelope" và lý do ở unmapped["siem.envelope_error"]; parser đã hỏng thì lý do của parser đứng trước.
func TestNormalize_EnvelopeError_INV04(t *testing.T) {
	t.Parallel()
	const reason = "no event field"
	broken := func(env *ingestv1.RawRecord) {
		env.EnvelopeError = reason
		env.Attributes = map[string]string{"host": "h"}
	}
	tests := []struct {
		name, source, line string
		parseError         string
		class              uint32
	}{
		{name: "parser đọc được", source: "web01", line: shellHeader + shellBare, parseError: "envelope", class: 3002},
		{name: "parser cũng hỏng", source: "web01", line: "xin chào", parseError: "syntax"},
		{name: "nguồn lạ", source: "ghost", line: "xin chào", parseError: "unknown_source"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ev := shelled(t, newNormalizer(t), tt.source, tt.line, broken)
			if ev.GetParseError() != tt.parseError || ev.GetClassUid() != tt.class {
				t.Errorf("parse_error %q class %d, muốn %q %d", ev.GetParseError(), ev.GetClassUid(), tt.parseError, tt.class)
			}
			want := map[string]string{"envelope.host": "h", "siem.envelope_error": reason}
			if diff := cmp.Diff(want, unmappedOf(t, ev)); diff != "" {
				t.Errorf("unmapped (-muốn +nhận):\n%s", diff)
			}
		})
	}
}

// TestNormalize_EnvelopeSurvivesTooBig_INV04: sự kiện phải dựng lại vì quá lớn vẫn giữ phần vỏ, giờ của vỏ và lý do
// vỏ hỏng: cả ba nhỏ và có trần, còn mất chúng là mất thứ duy nhất không nằm trong raw_data.
func TestNormalize_EnvelopeSurvivesTooBig_INV04(t *testing.T) {
	t.Parallel()
	const head, tail = "Failed password for ", " from 45.9.1.2 port 4022 ssh2"
	line := head + strings.Repeat("\x01", 256<<10-len(head)-len(tail)) + tail
	shellTime := receivedAt.Add(-time.Hour)
	// Trường hợp xấu nhất của phần vỏ: 64 KiB toàn byte điều khiển, mỗi byte thành sáu ký tự trong JSON.
	big := strings.Repeat("\x01", 64<<10)
	ev := shelled(t, newNormalizer(t), "web01", line, func(env *ingestv1.RawRecord) {
		env.Attributes = map[string]string{"h": big}
		env.EnvelopeTime = timestamppb.New(shellTime)
		env.EnvelopeError = "envelope attributes exceed the limit"
	})
	if ev.GetParseError() != "too_big" || ev.GetClassUid() != 0 {
		t.Fatalf("parse_error %q class %d, muốn too_big", ev.GetParseError(), ev.GetClassUid())
	}
	if size := proto.Size(ev); size > 900_000 {
		t.Errorf("sự kiện %d byte, muốn không quá 900000", size)
	}
	if !ev.GetTime().AsTime().Equal(shellTime) || !bytes.Equal(ev.GetRawData(), []byte(line)) {
		t.Errorf("time %s, muốn giờ của vỏ %s", ev.GetTime().AsTime(), shellTime)
	}
	m := unmappedOf(t, ev)
	if m["envelope.h"] != big || m["siem.envelope_error"] != "envelope attributes exceed the limit" || len(m) != 2 {
		t.Errorf("unmapped có %d khoá, muốn envelope.h nguyên và siem.envelope_error", len(m))
	}
}

// TestNormalize_UnwrapByChannel: vỏ JSON của bộ chuyển log được bóc cho mọi kênh đi qua HTTP (ADR-0040), vì HEC sink
// của Vector và Fluent Bit đặt dòng gốc vào "message" hay "log" của "event"; syslog thì không.
func TestNormalize_UnwrapByChannel(t *testing.T) {
	t.Parallel()
	line := `{"log":"` + shellBare + `"}`
	tests := []struct {
		channel ingestv1.Channel
		user    string
	}{
		{ingestv1.Channel_CHANNEL_HTTP, "root"},
		{ingestv1.Channel_CHANNEL_SPLUNK_HEC, "root"},
		{ingestv1.Channel_CHANNEL_OTLP_HTTP, "root"},
		{ingestv1.Channel_CHANNEL_SYSLOG_TLS, ""},
	}
	for _, tt := range tests {
		t.Run(tt.channel.String(), func(t *testing.T) {
			t.Parallel()
			ev := shelled(t, newNormalizer(t), "web01", line, func(env *ingestv1.RawRecord) { env.Channel = tt.channel })
			if got := ev.GetColumns().GetUserName(); got != tt.user {
				t.Errorf("user_name %q, muốn %q", got, tt.user)
			}
		})
	}
}
