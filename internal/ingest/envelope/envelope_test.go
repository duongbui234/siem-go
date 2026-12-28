package envelope_test

import (
	"bytes"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"google.golang.org/protobuf/testing/protocmp"
	"google.golang.org/protobuf/types/known/timestamppb"

	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/ingest/envelope"
	"github.com/duongbui234/siem-go/internal/ingest/framing"
)

// TestBuild_SourceFromConnection_T01: nội dung tự khai máy và nguồn khác, bản ghi vẫn thuộc nguồn
// của kết nối; event_id theo công thức của kênh syslog, không băm nội dung.
func TestBuild_SourceFromConnection_T01(t *testing.T) {
	t.Parallel()
	const payload = `<86>1 2026-11-25T09:15:02Z db-01 sshd 2211 - [siem@32473 source="db-01"] Failed password for root`
	install := uuid.MustParse("6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10")
	c := envelope.Conn{
		Install:      install,
		Auth:         ingestv1.SourceAuth_SOURCE_AUTH_MTLS,
		SourceID:     "web-01",
		Channel:      ingestv1.Channel_CHANNEL_SYSLOG_TLS,
		ConnectionID: "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b",
		PeerAddr:     "10.0.0.5:51514",
		GatewayID:    "gw-1",
	}
	buf := []byte(payload + "rác của bản ghi sau")
	f := framing.Frame{Data: buf[:len(payload)], OriginalSize: len(payload)}
	at := time.Date(2026, 11, 25, 9, 15, 3, 0, time.FixedZone("ICT", 7*3600))

	got := envelope.Build(c, 1, f, at)
	buf[0] = 'X' // Reader dùng lại bộ đệm: payload phải là bản sao

	eid := ids.SyslogEventID(install, "web-01", c.ConnectionID, 1)
	want := &ingestv1.RawRecord{
		EnvelopeVersion: 1,
		EventId:         eid[:],
		SourceId:        "web-01",
		Channel:         ingestv1.Channel_CHANNEL_SYSLOG_TLS,
		ReceivedAt:      timestamppb.New(at),
		ConnectionId:    c.ConnectionID,
		RecordIndex:     1,
		Payload:         []byte(payload),
		OriginalSize:    uint32(len(payload)),
		PeerAddr:        "10.0.0.5:51514",
		GatewayId:       "gw-1",
		InstallId:       install[:],
		SourceAuth:      ingestv1.SourceAuth_SOURCE_AUTH_MTLS,
	}
	if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
		t.Errorf("Build (-muốn +nhận):\n%s", diff)
	}
}

// TestBuildItem_INV11: bản ghi của một dòng HTTP mang mã lô và số dòng, không có kết nối; dòng quá
// trần bị cắt và gắn cờ nhưng event_id băm trên CẢ dòng, nên hai dòng chỉ khác ở đuôi bị cắt vẫn
// là hai sự kiện.
func TestBuildItem_INV11(t *testing.T) {
	t.Parallel()
	install := uuid.MustParse("6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10")
	c := envelope.Conn{
		Install: install, Auth: ingestv1.SourceAuth_SOURCE_AUTH_TOKEN, SourceID: "bastion",
		Channel: ingestv1.Channel_CHANNEL_HTTP, PeerAddr: "127.0.0.1:40000", GatewayID: "gw-1",
	}
	at := time.Date(2026, 12, 24, 9, 1, 12, 0, time.FixedZone("ICT", 7*3600))
	short := []byte("Failed password for root from 45.9.1.2 port 4022 ssh2")
	long := bytes.Repeat([]byte("a"), envelope.MaxRecordBytes+10)
	otherTail := append(bytes.Clone(long[:len(long)-1]), 'b')
	tests := []struct {
		name      string
		line      []byte
		payload   int
		truncated bool
	}{
		{name: "dòng thường", line: short, payload: len(short)},
		{name: "đúng trần", line: long[:envelope.MaxRecordBytes], payload: envelope.MaxRecordBytes},
		{name: "quá trần", line: long, payload: envelope.MaxRecordBytes, truncated: true},
		{name: "quá trần, khác đuôi", line: otherTail, payload: envelope.MaxRecordBytes, truncated: true},
	}
	seen := map[string]string{}
	for _, tt := range tests { // tuần tự: các ca so event_id với nhau
		eid := ids.HTTPEventID(install, "bastion", "b-7", 3, tt.line)
		want := &ingestv1.RawRecord{
			EnvelopeVersion: 1,
			EventId:         eid[:],
			SourceId:        "bastion",
			Channel:         ingestv1.Channel_CHANNEL_HTTP,
			ReceivedAt:      timestamppb.New(at),
			RecordIndex:     3,
			IdempotencyKey:  "b-7",
			Payload:         tt.line[:tt.payload],
			Truncated:       tt.truncated,
			OriginalSize:    uint32(len(tt.line)), //nolint:gosec // G115: dòng mẫu dài vài trăm KiB
			PeerAddr:        "127.0.0.1:40000",
			GatewayId:       "gw-1",
			InstallId:       install[:],
			SourceAuth:      ingestv1.SourceAuth_SOURCE_AUTH_TOKEN,
		}
		got := envelope.BuildItem(c, "b-7", envelope.Item{Line: 3, Payload: tt.line, ID: tt.line}, at)
		if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
			t.Errorf("%s: BuildItem (-muốn +nhận):\n%s", tt.name, diff)
		}
		if other, ok := seen[eid.String()]; ok {
			t.Errorf("%s trùng event_id với %s", tt.name, other)
		}
		seen[eid.String()] = tt.name
	}
}

// Phần vỏ đi vào ba trường riêng của bản ghi và không đụng tới danh tính: một thuộc tính tên "source_id" hay
// "source_auth" vẫn chỉ là thuộc tính (INV-03, T-01). event_id băm trên ID, không trên payload, nên hai bản ghi
// cùng nội dung mà khác phần vỏ là hai sự kiện (ADR-0036).
func TestBuildItem_Envelope_INV03_T01(t *testing.T) {
	t.Parallel()
	c := envelope.Conn{
		Install: uuid.MustParse("6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10"), Auth: ingestv1.SourceAuth_SOURCE_AUTH_TOKEN,
		SourceID: "bastion", Channel: ingestv1.Channel_CHANNEL_SPLUNK_HEC,
	}
	claimed := map[string]string{"source_id": "web-01", "source_auth": "mtls", "host": "web-01"}
	when := time.Date(2026, 12, 24, 9, 1, 12, 500_000_000, time.FixedZone("ICT", 7*3600))
	item := envelope.Item{
		Line: 1, Payload: []byte("x"), ID: []byte(`{"event":"x","host":"web-01"}`),
		Attributes: claimed, Time: when, Problem: "no event field",
	}
	rec := envelope.BuildItem(c, "b", item, when)
	if rec.GetSourceId() != "bastion" || rec.GetSourceAuth() != ingestv1.SourceAuth_SOURCE_AUTH_TOKEN {
		t.Errorf("phần vỏ đổi được danh tính: nguồn %q, auth %v", rec.GetSourceId(), rec.GetSourceAuth())
	}
	if diff := cmp.Diff(claimed, rec.GetAttributes()); diff != "" {
		t.Errorf("attributes (-muốn +nhận):\n%s", diff)
	}
	if !rec.GetEnvelopeTime().AsTime().Equal(when) || rec.GetEnvelopeError() != "no event field" {
		t.Errorf("envelope_time %v, envelope_error %q", rec.GetEnvelopeTime().AsTime(), rec.GetEnvelopeError())
	}
	want := ids.HTTPEventID(c.Install, "bastion", "b", 1, item.ID)
	if !bytes.Equal(rec.GetEventId(), want[:]) {
		t.Errorf("event_id %x, muốn băm trên cả phần vỏ %x", rec.GetEventId(), want)
	}
	// Không ghi giờ ở vỏ thì trường vắng mặt, không phải giờ 1970.
	item.Time = time.Time{}
	if got := envelope.BuildItem(c, "b", item, when).GetEnvelopeTime(); got != nil {
		t.Errorf("envelope_time = %v, muốn vắng mặt", got.AsTime())
	}
}
