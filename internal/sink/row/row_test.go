package row_test

import (
	"errors"
	"math"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/sink/row"
)

var received = time.Date(2026, 12, 22, 8, 0, 1, 250e6, time.UTC)

// at là vị trí Kafka giả của các bản ghi trong bộ test.
var at = row.Position{TopicID: [16]byte{0xab, 0xcd}, Partition: 7, Offset: 1234}

func event() *eventv1.NormalizedEvent {
	src := netip.MustParseAddr("::ffff:203.0.113.7").As16()
	return &eventv1.NormalizedEvent{
		SchemaVersion: 1,
		InstallId:     testkit.InstallID[:],
		SourceAuth:    ingestv1.SourceAuth_SOURCE_AUTH_MTLS,
		EventId:       []byte("0123456789abcdef"),
		SourceId:      "web01",
		Time:          timestamppb.New(received.Add(-time.Second)),
		ReceivedAt:    timestamppb.New(received),
		ClassUid:      3002, CategoryUid: 3, ActivityId: 1, TypeUid: 300201,
		SeverityId: 1, StatusId: 99,
		StorageClass: 2,
		ExpiresAt:    timestamppb.New(received.AddDate(0, 0, 30)),
		Columns:      &eventv1.Columns{UserName: "root", SrcIp: src[:], SrcPort: 52144},
		OcsfJson:     []byte(`{"class_uid":3002}`),
		RawData:      []byte("Failed password for root"),
		TimeSuspect:  true,
	}
}

func encode(t testing.TB, ev *eventv1.NormalizedEvent) []byte {
	t.Helper()
	b, err := proto.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Bản ghi hỏng phải bị bắt trước INSERT: driver cắt cụt hay cuộn vòng im lặng nhiều giá trị trong
// số này, và một dòng thiếu expires_at bị TTL xoá ngay.
func TestDecode_Rejects(t *testing.T) {
	t.Parallel()
	set := func(f func(*eventv1.NormalizedEvent)) []byte {
		ev := event()
		f(ev)
		return encode(t, ev)
	}
	tests := []struct {
		name   string
		value  []byte
		reason string
	}{
		{"không phải protobuf", []byte{0xff, 0xff, 0xff}, "event not decodable"},
		{"không có nguồn", set(func(e *eventv1.NormalizedEvent) { e.SourceId = "" }), "source id is empty"},
		{"event_id 15 byte", set(func(e *eventv1.NormalizedEvent) { e.EventId = e.EventId[:15] }), "event_id is not 16 bytes"},
		{"event_id 17 byte", set(func(e *eventv1.NormalizedEvent) { e.EventId = append(e.EventId, 'x') }), "event_id is not 16 bytes"},
		{"src_ip 4 byte", set(func(e *eventv1.NormalizedEvent) { e.Columns.SrcIp = []byte{1, 2, 3, 4} }), "ip address is not 16 bytes"},
		{"dst_ip 17 byte", set(func(e *eventv1.NormalizedEvent) { e.Columns.DstIp = make([]byte, 17) }), "ip address is not 16 bytes"},
		{"cổng quá 65535", set(func(e *eventv1.NormalizedEvent) { e.Columns.DstPort = 65536 }), "number out of column range"},
		{"severity quá 255", set(func(e *eventv1.NormalizedEvent) { e.SeverityId = 256 }), "number out of column range"},
		{"status quá 255", set(func(e *eventv1.NormalizedEvent) { e.StatusId = 256 }), "number out of column range"},
		{"storage_class quá 7", set(func(e *eventv1.NormalizedEvent) { e.StorageClass = 8 }), "number out of column range"},
		{"category quá 65535", set(func(e *eventv1.NormalizedEvent) { e.CategoryUid = 65536 }), "number out of column range"},
		{"activity quá 65535", set(func(e *eventv1.NormalizedEvent) { e.ActivityId = 65536 }), "number out of column range"},
		{"http_status quá 65535", set(func(e *eventv1.NormalizedEvent) { e.Columns.HttpStatus = 65536 }), "number out of column range"},
		{"thiếu time", set(func(e *eventv1.NormalizedEvent) { e.Time = nil }), "timestamp missing or out of column range"},
		{"thiếu received_at", set(func(e *eventv1.NormalizedEvent) { e.ReceivedAt = nil }), "timestamp missing or out of column range"},
		{"thiếu expires_at", set(func(e *eventv1.NormalizedEvent) { e.ExpiresAt = nil }), "timestamp missing or out of column range"},
		{"expires_at là epoch", set(func(e *eventv1.NormalizedEvent) { e.ExpiresAt = &timestamppb.Timestamp{} }), "timestamp missing or out of column range"},
		{"expires_at quá miền DateTime", set(func(e *eventv1.NormalizedEvent) {
			e.ExpiresAt = timestamppb.New(time.Date(2107, 1, 1, 0, 0, 0, 0, time.UTC))
		}), "timestamp missing or out of column range"},
		{"time trước 1900", set(func(e *eventv1.NormalizedEvent) {
			e.Time = timestamppb.New(time.Date(1899, 12, 31, 0, 0, 0, 0, time.UTC))
		}), "timestamp missing or out of column range"},
		{"time quá miền DateTime64", set(func(e *eventv1.NormalizedEvent) {
			e.Time = timestamppb.New(time.Date(2300, 1, 1, 0, 0, 0, 0, time.UTC))
		}), "timestamp missing or out of column range"},
		{"timestamp sai", set(func(e *eventv1.NormalizedEvent) { e.Time = &timestamppb.Timestamp{Seconds: 1, Nanos: math.MaxInt32} }), "timestamp missing or out of column range"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := row.Decode(tt.value, at, testkit.InstallGate())
			var rej *row.Reject
			if !errors.As(err, &rej) || rej.Reason != tt.reason {
				t.Fatalf("Decode = %v, muốn Reject %q", err, tt.reason)
			}
			// T-17: lý do là chuỗi cố định, không kèm giá trị của bản ghi.
			if strings.Contains(err.Error(), "root") {
				t.Errorf("lỗi lộ nội dung bản ghi: %v", err)
			}
		})
	}
}

// Giá trị biên hợp lệ không bị từ chối, và cột vắng mặt thành giá trị rỗng của ClickHouse.
func TestDecode_AcceptsEdges(t *testing.T) {
	t.Parallel()
	ev := event()
	ev.Columns = nil // Base Event không trích được cột nào
	ev.SeverityId, ev.StorageClass = 255, 7
	ev.CategoryUid, ev.ActivityId = 65535, 65535
	r, err := row.Decode(encode(t, ev), at, testkit.InstallGate())
	if err != nil {
		t.Fatalf("Decode = %v, muốn nhận", err)
	}
	cols := row.Columns([]row.Row{r, r, r})
	values := map[string]any{}
	for _, c := range cols {
		values[c.Name] = c.Values
		if n := reflect.ValueOf(c.Values).Len(); n != 3 {
			t.Errorf("cột %s có %d giá trị, muốn 3", c.Name, n)
		}
	}
	// Ba cột vị trí phải mang đúng vị trí đã đưa cho Decode, không phải giá trị zero.
	want := map[string]any{
		"topic_id":  []uuid.UUID{at.TopicID, at.TopicID, at.TopicID},
		"partition": []uint16{7, 7, 7},
		"offset":    []uint64{1234, 1234, 1234},
	}
	for name, w := range want {
		if !reflect.DeepEqual(values[name], w) {
			t.Errorf("cột %s = %v, muốn %v", name, values[name], w)
		}
	}
}

// TestDecode_InstallID: mã sai dạng hay source_auth thiếu là *Reject (vào DLQ); mã lạ là
// *install.MismatchError, không phải *Reject, để writer dừng thay vì đẩy vào DLQ.
func TestDecode_InstallID(t *testing.T) {
	t.Parallel()
	other := uuid.MustParse("0b9d6c1e-52a4-4f0f-8a37-c1d2e3f40516")
	tests := []struct {
		name    string
		edit    func(*eventv1.NormalizedEvent)
		foreign bool
		reason  string
	}{
		{name: "thiếu mã", edit: func(e *eventv1.NormalizedEvent) { e.InstallId = nil }, reason: "invalid install id"},
		{
			name: "thiếu source_auth", reason: "invalid source auth",
			edit: func(e *eventv1.NormalizedEvent) { e.SourceAuth = ingestv1.SourceAuth_SOURCE_AUTH_UNSPECIFIED },
		},
		{name: "mã lạ", edit: func(e *eventv1.NormalizedEvent) { e.InstallId = other[:] }, foreign: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ev := event()
			tt.edit(ev)
			_, err := row.Decode(encode(t, ev), at, testkit.InstallGate())
			var reject *row.Reject
			var mismatch *install.MismatchError
			if tt.foreign {
				if !errors.As(err, &mismatch) || errors.As(err, &reject) {
					t.Errorf("Decode = %v, muốn *MismatchError không phải *Reject", err)
				}
				return
			}
			if !errors.As(err, &reject) || reject.Reason != tt.reason {
				t.Errorf("Decode = %v, muốn *Reject %q", err, tt.reason)
			}
		})
	}
}

// Cột partition là UInt16 và driver cuộn vòng im lặng số lớn hơn, nên vị trí ngoài khoảng bị từ
// chối thay vì ghi sai.
func TestDecode_Position(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		at   row.Position
		ok   bool
	}{
		{name: "partition lớn nhất", at: row.Position{Partition: 65535, Offset: math.MaxInt64}, ok: true},
		{name: "partition 65536", at: row.Position{Partition: 65536}},
		{name: "partition âm", at: row.Position{Partition: -1}},
		{name: "offset âm", at: row.Position{Offset: -1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := row.Decode(encode(t, event()), tt.at, testkit.InstallGate())
			var rej *row.Reject
			if tt.ok != (err == nil) || (!tt.ok && (!errors.As(err, &rej) || rej.Reason != "kafka position out of column range")) {
				t.Errorf("Decode ở %+v = %v", tt.at, err)
			}
		})
	}
}
