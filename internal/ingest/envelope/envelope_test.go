package envelope_test

import (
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

	got, err := envelope.Build(c, 1, f, at)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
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
	if diff := cmp.Diff(want, got, protocmp.Transform(), protocmp.IgnoreFields(&ingestv1.RawRecord{}, "ingest_attempt_id")); diff != "" {
		t.Errorf("Build (-muốn +nhận):\n%s", diff)
	}
	if u, err := uuid.Parse(got.GetIngestAttemptId()); err != nil || u.Version() != 7 {
		t.Errorf("ingest_attempt_id = %q, muốn UUIDv7", got.GetIngestAttemptId())
	}
}
