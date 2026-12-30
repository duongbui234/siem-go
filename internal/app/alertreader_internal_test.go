package app

import (
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	alertv1 "github.com/duongbui234/siem-go/gen/siem/alert/v1"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// TestDecodeHealth_EventRange_INV10: quãng giờ sự kiện của bản tin "bị cắt" tới được detect (ADR-0055). Quãng thiếu hay
// sai dạng thì chỉ mất quãng, không mất bản tin: bỏ cả bản tin là mất luôn khoảng hở, chỗ duy nhất còn nói luật đã đếm
// thiếu.
func TestDecodeHealth_EventRange_INV10(t *testing.T) {
	early := time.Date(2026, 12, 30, 7, 0, 0, 0, time.UTC)
	late := early.Add(time.Hour)
	bad := &timestamppb.Timestamp{Nanos: -1}
	cases := []struct {
		name             string
		state            alertv1.RuleState
		reason           string
		from, to         *timestamppb.Timestamp
		wantFrom, wantTo time.Time
	}{
		{
			"đủ quãng", alertv1.RuleState_RULE_STATE_TRUNCATED, contract.ReasonRateLimit,
			timestamppb.New(early), timestamppb.New(late), early, late,
		},
		{
			"một thời điểm", alertv1.RuleState_RULE_STATE_TRUNCATED, contract.ReasonRateLimit,
			timestamppb.New(early), timestamppb.New(early), early, early,
		},
		{"matcher bản cũ", alertv1.RuleState_RULE_STATE_TRUNCATED, contract.ReasonRateLimit, nil, nil, time.Time{}, time.Time{}},
		{
			"thiếu một đầu", alertv1.RuleState_RULE_STATE_TRUNCATED, contract.ReasonRateLimit,
			timestamppb.New(early), nil,
			time.Time{},
			time.Time{},
		},
		{
			"ngược", alertv1.RuleState_RULE_STATE_TRUNCATED, contract.ReasonRateLimit,
			timestamppb.New(late), timestamppb.New(early),
			time.Time{},
			time.Time{},
		},
		{
			"giờ hỏng", alertv1.RuleState_RULE_STATE_TRUNCATED, contract.ReasonRateLimit,
			timestamppb.New(early), bad,
			time.Time{},
			time.Time{},
		},
		{
			"trạng thái khác không mang quãng", alertv1.RuleState_RULE_STATE_LOST, contract.ReasonEventsLost,
			timestamppb.New(early), timestamppb.New(late),
			time.Time{},
			time.Time{},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			value, err := proto.Marshal(&alertv1.RuleHealth{
				InstallId: testkit.InstallID[:], RuleId: "ssh-fail", RuleVersion: 1, State: c.state, Reason: c.reason,
				From: timestamppb.New(late), To: timestamppb.New(late), Dropped: 1, EventFrom: c.from, EventTo: c.to,
			})
			if err != nil {
				t.Fatal(err)
			}
			got, err := (&alertReader{gate: testkit.InstallGate()}).decodeHealth(&kafkax.Record{Value: value})
			if err != nil {
				t.Fatalf("decodeHealth: %v", err)
			}
			if !got.EventFrom.Equal(c.wantFrom) || !got.EventTo.Equal(c.wantTo) {
				t.Fatalf("quãng = [%v, %v], muốn [%v, %v]", got.EventFrom, got.EventTo, c.wantFrom, c.wantTo)
			}
		})
	}
}
