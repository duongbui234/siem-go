package consume_test

import (
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	alertv1 "github.com/duongbui234/siem-go/gen/siem/alert/v1"
	"github.com/duongbui234/siem-go/internal/alertcase/consume"
	"github.com/duongbui234/siem-go/internal/alertcase/store"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// alertID là fixture của 06-1 mục 3.3.
const alertID = "b2112e3434e29b0b33c4fd55bbdccb96a972e848b6f0e1d61592ef497eac352b"

var signalID = ids.SignalID{0xaa, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}

func at(s string) *timestamppb.Timestamp {
	v, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		panic(err)
	}
	return timestamppb.New(v)
}

func sampleAlert() *alertv1.Alert {
	return &alertv1.Alert{
		SchemaVersion:   1,
		InstallId:       testkit.InstallID[:],
		AlertId:         alertID,
		TenantId:        "acme",
		RuleId:          "ssh-bruteforce",
		RuleVersion:     3,
		RuleName:        "SSH brute force",
		Severity:        alertv1.Severity_SEVERITY_HIGH,
		EntityKey:       "ip:45.9.1.2",
		WindowStart:     at("2026-11-25T10:00:00Z"),
		WindowEnd:       at("2026-11-25T10:02:00Z"),
		FirstEventTime:  at("2026-11-25T10:00:03.12Z"),
		LastEventTime:   at("2026-11-25T10:01:41Z"),
		EventCount:      12,
		SampleEventIds:  [][]byte{{0x67, 0x5b, 0x1b, 0x9c, 0xc1, 0x72, 0x20, 0x78, 0xe1, 0xe3, 0x0a, 0x46, 0x9d, 0x45, 0x71, 0x8f}},
		Fields:          map[string]string{"src_ip": "45.9.1.2"},
		MitreTechniques: []string{"T1110"},
		MitreTactics:    []string{"TA0006"},
		Origin:          alertv1.Origin_ORIGIN_SCHEDULED_RULE,
		DetectedAt:      at("2026-11-25T10:02:00Z"),
		RiskScore:       60,
		SignalId:        signalID[:],
	}
}

func encode(t *testing.T, a *alertv1.Alert) []byte {
	t.Helper()
	b, err := proto.Marshal(a)
	if err != nil {
		t.Fatalf("mã hoá Alert: %v", err)
	}
	return b
}

func TestDecode_Valid(t *testing.T) {
	t.Parallel()
	got, err := consume.Decode([]byte("acme"), encode(t, sampleAlert()), testkit.InstallGate())
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if got.Tenant.String() != "acme" || got.SignalID != signalID {
		t.Errorf("tenant, signal_id = %s, %s; muốn acme, %s", got.Tenant, got.SignalID, signalID)
	}
	want := store.Alert{
		AlertID:         alertID,
		RuleID:          "ssh-bruteforce",
		RuleVersion:     3,
		RuleName:        "SSH brute force",
		Origin:          "scheduled_rule",
		Severity:        store.SeverityHigh,
		EntityKey:       "ip:45.9.1.2",
		WindowStart:     time.Date(2026, 11, 25, 10, 0, 0, 0, time.UTC),
		FirstEventTime:  time.Date(2026, 11, 25, 10, 0, 3, 120_000_000, time.UTC),
		LastEventTime:   time.Date(2026, 11, 25, 10, 1, 41, 0, time.UTC),
		EventCount:      12,
		RiskScore:       60,
		SampleEventIDs:  []string{"675b1b9cc1722078e1e30a469d45718f"},
		Fields:          map[string]string{"src_ip": "45.9.1.2"},
		MITRETechniques: []string{"T1110"},
		MITRETactics:    []string{"TA0006"},
		DetectedAt:      time.Date(2026, 11, 25, 10, 2, 0, 0, time.UTC),
	}
	if diff := cmp.Diff(want, got.Alert); diff != "" {
		t.Errorf("cảnh báo (-muốn +nhận):\n%s", diff)
	}
}

func TestDecode_Origins(t *testing.T) {
	t.Parallel()
	for o, want := range map[alertv1.Origin]string{
		alertv1.Origin_ORIGIN_SCHEDULED_RULE: "scheduled_rule",
		alertv1.Origin_ORIGIN_INSTANT_RULE:   "instant_rule",
		alertv1.Origin_ORIGIN_IOC_BACKMATCH:  "ioc_backmatch",
		alertv1.Origin_ORIGIN_CORRELATION:    "correlation",
		alertv1.Origin_ORIGIN_RISK_RULE:      "risk_rule",
	} {
		a := sampleAlert()
		a.Origin, a.OriginRef = o, "ext-1"
		got, err := consume.Decode([]byte("acme"), encode(t, a), testkit.InstallGate())
		if err != nil || got.Alert.Origin != want || got.Alert.OriginRef != "ext-1" {
			t.Errorf("Decode(%s) = %q, %q, %v; muốn %q, ext-1", o, got.Alert.Origin, got.Alert.OriginRef, err, want)
		}
	}
}

// PostgreSQL từ chối NUL trong text và jsonb. Không đổi thì một tên đăng nhập chứa NUL làm mất
// cảnh báo về chính kẻ gửi nó (06-7 mục 3.1).
func TestDecode_ReplacesNUL(t *testing.T) {
	t.Parallel()
	a := sampleAlert()
	a.EntityKey = "user:ad\x00min"
	a.OriginRef = "x\x00"
	a.Fields = map[string]string{"user\x00name": "ad\x00min"}
	got, err := consume.Decode([]byte("acme"), encode(t, a), testkit.InstallGate())
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if got.Alert.EntityKey != "user:ad\uFFFDmin" || got.Alert.OriginRef != "x\uFFFD" {
		t.Errorf("entity_key, origin_ref = %q, %q; muốn NUL thành U+FFFD", got.Alert.EntityKey, got.Alert.OriginRef)
	}
	if diff := cmp.Diff(map[string]string{"user\uFFFDname": "ad\uFFFDmin"}, got.Alert.Fields); diff != "" {
		t.Errorf("fields (-muốn +nhận):\n%s", diff)
	}
}

// Mỗi điều kiện sai lược đồ ở 06-7 mục 3.1 một dòng.
func TestDecode_Invalid(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		key  string
		edit func(*alertv1.Alert)
		want string // lý do phải nêu, để người vận hành biết trường nào sai
	}{
		{"khoá không phải slug", "ACME!", nil, "tenant"},
		{"khoá rỗng", "", nil, "tenant"},
		// T-02: tenant của thân khác khoá thì không ghi cho bên nào.
		{"tenant trong thân khác khoá", "globex", nil, "tenant_id"},
		{"install_id thiếu", "acme", func(a *alertv1.Alert) { a.InstallId = nil }, "install_id"},
		{"alert_id ngắn", "acme", func(a *alertv1.Alert) { a.AlertId = "ab" }, "alert_id"},
		{"alert_id chữ hoa", "acme", func(a *alertv1.Alert) { a.AlertId = strings.ToUpper(alertID) }, "alert_id"},
		{"signal_id thiếu", "acme", func(a *alertv1.Alert) { a.SignalId = nil }, "signal_id"},
		{"signal_id dài 17 byte", "acme", func(a *alertv1.Alert) { a.SignalId = make([]byte, 17) }, "signal_id"},
		{"rule_id rỗng", "acme", func(a *alertv1.Alert) { a.RuleId = "" }, "rule_id"},
		{"entity_key rỗng", "acme", func(a *alertv1.Alert) { a.EntityKey = "" }, "entity_key"},
		{"severity chưa đặt", "acme", func(a *alertv1.Alert) { a.Severity = 0 }, "severity"},
		{"severity 6", "acme", func(a *alertv1.Alert) { a.Severity = 6 }, "severity"},
		{"origin chưa đặt", "acme", func(a *alertv1.Alert) { a.Origin = 0 }, "origin"},
		{"origin lạ", "acme", func(a *alertv1.Alert) { a.Origin = 99 }, "origin"},
		{"risk_score 101", "acme", func(a *alertv1.Alert) { a.RiskScore = 101 }, "risk_score"},
		{"rule_version vượt integer", "acme", func(a *alertv1.Alert) { a.RuleVersion = math.MaxInt32 + 1 }, "rule_version"},
		{"event_count vượt bigint", "acme", func(a *alertv1.Alert) { a.EventCount = math.MaxInt64 + 1 }, "event_count"},
		{"thiếu window_start", "acme", func(a *alertv1.Alert) { a.WindowStart = nil }, "window_start"},
		{"thiếu first_event_time", "acme", func(a *alertv1.Alert) { a.FirstEventTime = nil }, "first_event_time"},
		{"thiếu last_event_time", "acme", func(a *alertv1.Alert) { a.LastEventTime = nil }, "last_event_time"},
		{"thiếu detected_at", "acme", func(a *alertv1.Alert) { a.DetectedAt = nil }, "detected_at"},
		{"window_start ngoài khoảng của Timestamp", "acme", func(a *alertv1.Alert) { a.WindowStart.Seconds = math.MaxInt64 }, "window_start"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			a := sampleAlert()
			if tt.edit != nil {
				tt.edit(a)
			}
			_, err := consume.Decode([]byte(tt.key), encode(t, a), testkit.InstallGate())
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Decode = %v, muốn lỗi nêu %q", err, tt.want)
			}
		})
	}
	t.Run("thân không giải mã được", func(t *testing.T) {
		t.Parallel()
		if _, err := consume.Decode([]byte("acme"), []byte("\xff\xff rác"), testkit.InstallGate()); err == nil {
			t.Error("Decode(rác) không lỗi")
		}
	})
}

// T-17: lý do ghi vào log ERROR nên không được chứa giá trị lấy từ log của tenant.
func TestDecode_ErrorHidesContent_T17(t *testing.T) {
	t.Parallel()
	const secret = "S3cretUser"
	a := sampleAlert()
	a.AlertId, a.EntityKey, a.OriginRef, a.TenantId = secret, "user:"+secret, secret, secret
	a.Fields = map[string]string{secret: secret}
	for _, key := range []string{"acme", "Khoá " + secret} {
		_, err := consume.Decode([]byte(key), encode(t, a), testkit.InstallGate())
		if err == nil || strings.Contains(err.Error(), secret) {
			t.Errorf("Decode(khoá %q) = %v; muốn lỗi không chứa nội dung", key, err)
		}
	}
}

// TestDecode_ForeignInstall: cảnh báo của bản cài khác trả *install.MismatchError để vòng đọc dừng,
// kể cả khi bản đó còn sai trường khác; không được thành "bản ghi hỏng" rồi bị bỏ qua.
func TestDecode_ForeignInstall(t *testing.T) {
	t.Parallel()
	other := uuid.MustParse("0b9d6c1e-52a4-4f0f-8a37-c1d2e3f40516")
	for name, edit := range map[string]func(*alertv1.Alert){
		"chỉ mã lạ":           func(*alertv1.Alert) {},
		"mã lạ, severity sai": func(a *alertv1.Alert) { a.Severity = 99 },
	} {
		a := sampleAlert()
		a.InstallId = other[:]
		edit(a)
		_, err := consume.Decode([]byte("acme"), encode(t, a), testkit.InstallGate())
		var mismatch *install.MismatchError
		if !errors.As(err, &mismatch) || mismatch.Got != other {
			t.Errorf("%s: Decode = %v, muốn *MismatchError của %s", name, err, other)
		}
	}
}
