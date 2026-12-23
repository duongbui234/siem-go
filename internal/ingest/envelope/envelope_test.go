package envelope_test

import (
	"encoding/hex"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"google.golang.org/protobuf/testing/protocmp"
	"google.golang.org/protobuf/types/known/timestamppb"

	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/ingest/envelope"
	"github.com/duongbui234/siem-go/internal/ingest/framing"
	"github.com/duongbui234/siem-go/internal/tenant/tenanttest"
)

// TestBuild_TenantFromConnection_T01: nội dung tự khai tenant globex, kết nối thuộc acme → bản ghi thuộc acme; globex chỉ
// nằm ở tenant_hint để đối chiếu.
func TestBuild_TenantFromConnection_T01(t *testing.T) {
	t.Parallel()
	const payload = `<86>1 2026-11-25T09:15:02Z h sshd 2211 - [siem@32473 tenant="globex"] Failed password for root`
	install := uuid.MustParse("6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10")
	c := envelope.Conn{
		Install:      install,
		Auth:         ingestv1.SourceAuth_SOURCE_AUTH_MTLS,
		Tenant:       tenanttest.New(t, "acme"),
		SourceID:     "web01",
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

	// event_id theo fixture 06-1 mục 3.1 (bản ghi 1 của kết nối đó).
	eid, _ := hex.DecodeString("7a3ebf03f6aa886d3934265786474460")
	want := &ingestv1.RawRecord{
		EnvelopeVersion: 1,
		EventId:         eid,
		TenantId:        "acme",
		SourceId:        "web01",
		Channel:         ingestv1.Channel_CHANNEL_SYSLOG_TLS,
		ReceivedAt:      timestamppb.New(at),
		ConnectionId:    c.ConnectionID,
		RecordIndex:     1,
		Payload:         []byte(payload),
		OriginalSize:    uint32(len(payload)),
		PeerAddr:        "10.0.0.5:51514",
		GatewayId:       "gw-1",
		TenantHint:      "globex",
		InstallId:       install[:],
		SourceAuth:      ingestv1.SourceAuth_SOURCE_AUTH_MTLS,
	}
	if diff := cmp.Diff(want, got, protocmp.Transform(), protocmp.IgnoreFields(&ingestv1.RawRecord{}, "ingest_attempt_id")); diff != "" {
		t.Errorf("Build (-muốn +nhận):\n%s", diff)
	}
	if u, err := uuid.Parse(got.GetIngestAttemptId()); err != nil || u.Version() != 7 {
		t.Errorf("ingest_attempt_id = %q, muốn UUIDv7", got.GetIngestAttemptId())
	}
	if k := string(envelope.Key(got)); k != "acme|web01" {
		t.Errorf("Key = %q, muốn %q", k, "acme|web01")
	}
}

func TestTenantHint(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		msg  string
		want string
	}{
		{name: "loggen", msg: `<86>1 2026-11-25T09:15:02.123456+07:00 acme-bastion-01 sshd 2211 sshd [siem@32473 tenant="acme"] Failed`, want: "acme"},
		{name: "không có SD", msg: `<86>1 2026-11-25T09:15:02Z h sshd 1 - - Failed`, want: ""},
		{name: "phần tử khác đứng trước", msg: `<86>1 - h a - - [x@1 a="]" b="c"][siem@32473 env="p" tenant="globex"] m`, want: "globex"},
		{name: "ký tự thoát", msg: `<86>1 - h a - - [siem@32473 tenant="a\"b\]c\\d"] m`, want: `a"b]c\d`},
		{name: "tenant ở SD-ID khác không tính", msg: `<86>1 - h a - - [other@1 tenant="globex"] m`, want: ""},
		{name: "tenant trong MSG không tính", msg: `<86>1 - h a - - - [siem@32473 tenant="globex"]`, want: ""},
		{name: "RFC 3164", msg: `<34>Oct 11 22:14:15 mymachine su: [siem@32473 tenant="globex"]`, want: ""},
		{name: "SD hỏng thiếu nháy đóng", msg: `<86>1 - h a - - [siem@32473 tenant="globex] m`, want: ""},
		{name: "header thiếu trường", msg: `<86>1 - h`, want: ""},
		{name: "rỗng", msg: ``, want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := envelope.TenantHint([]byte(tt.msg)); got != tt.want {
				t.Errorf("TenantHint(%q) = %q, muốn %q", tt.msg, got, tt.want)
			}
		})
	}
}
