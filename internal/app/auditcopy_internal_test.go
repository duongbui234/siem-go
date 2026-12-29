package app

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/protobuf/proto"

	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// auditRecord là một dòng tổng của nhật ký: 40 lần đăng nhập sai gộp làm một.
func auditRecord() audit.Record {
	return audit.Record{
		Seq: 12, At: time.Date(2026, 12, 29, 9, 0, 0, 0, time.UTC), Actor: "truc-1", Action: "auth.login", Object: "truc-1",
		Result: audit.Denied, ClientIP: "203.0.113.9", Detail: `{"count":40,"since":"2026-12-29T08:50:00Z"}`, Hash: audit.Hash{7},
	}
}

// Mỗi dòng kiểm toán thành một sự kiện của nguồn "audit" trong events.norm: mã suy từ số và băm của dòng (ADR-0049), dòng
// gộp mang số lần, và raw_data là dòng nguyên văn mà audit.Copies đọc lại được.
func TestAuditCopier_Writes(t *testing.T) {
	t.Parallel()
	p := &fakeProducer{}
	c := &auditCopier{install: testkit.InstallID, norm: newNorm(fakeQueue{measured: measured()}, p)}
	if err := c.write(t.Context(), []audit.Record{auditRecord()}); err != nil {
		t.Fatal(err)
	}
	if len(p.sent) != 1 || p.sent[0].Topic != "p-events.norm" {
		t.Fatalf("đã gửi %d bản ghi", len(p.sent))
	}
	var ev eventv1.NormalizedEvent
	if err := proto.Unmarshal(p.sent[0].Value, &ev); err != nil {
		t.Fatal(err)
	}
	id := ids.AuditEventID(testkit.InstallID, 12, audit.Hash{7})
	if ev.GetSourceId() != "audit" || string(ev.GetEventId()) != string(id[:]) || ev.GetClassUid() != 3002 || ev.GetStatusId() != 2 ||
		!strings.Contains(ev.GetUnmappedJson(), `"count":"40"`) || !strings.Contains(string(ev.GetRawData()), `"seq":12`) {
		t.Errorf("sự kiện = %v", &ev)
	}
	if age := time.Since(ev.GetReceivedAt().AsTime()); age < 0 || age > time.Minute {
		t.Errorf("received_at cách đây %s, muốn là lúc chép", age)
	}
}

// Kafka từ chối thì lỗi, để mốc không dời.
func TestAuditCopier_Refused(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]*auditCopier{
		"Kafka từ chối": {norm: newNorm(fakeQueue{measured: measured()}, &fakeProducer{err: errors.New("broker gone")})},
		"hàng đợi đầy":  {norm: newNorm(fakeQueue{measured: measured(), why: "full"}, &fakeProducer{})},
	} {
		if err := c.write(t.Context(), []audit.Record{auditRecord()}); err == nil {
			t.Errorf("%s: write = nil", name)
		}
	}
}

// Nơi bản sao nằm: chính máy này dưới mọi cái tên của nó, máy khác, chưa khai, và không biết.
func TestCopyPlace(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, endpoint string
		addrs          []string
		err            error
		want           audit.Place
	}{
		{"chưa khai", "", nil, nil, audit.PlaceNone},
		{"loopback", "kho.lab:8334", []string{"127.0.0.1"}, nil, audit.PlaceSameHost},
		{"loopback IPv6", "kho.lab", []string{"::1"}, nil, audit.PlaceSameHost},
		{"địa chỉ của card mạng", "kho.lab:8334", []string{"198.51.100.7", "192.168.1.20"}, nil, audit.PlaceSameHost},
		{"IPv4 trong vỏ IPv6", "kho.lab:8334", []string{"::ffff:192.168.1.20"}, nil, audit.PlaceSameHost},
		{"máy khác cùng mạng", "kho.lab:8334", []string{"192.168.1.21"}, nil, audit.PlaceElsewhere},
		{"DNS chết", "kho.lab:8334", nil, errors.New("no such host"), audit.PlaceUnknown},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := newCopyPlace(tt.endpoint)
			p.resolve = func(_ context.Context, host string) ([]netip.Addr, error) {
				if host != "kho.lab" {
					t.Errorf("phân giải %q, muốn tên không có cổng", host)
				}
				out := make([]netip.Addr, len(tt.addrs))
				for i, a := range tt.addrs {
					out[i] = netip.MustParseAddr(a)
				}
				return out, tt.err
			}
			p.own = func() ([]net.Addr, error) {
				return []net.Addr{&net.IPNet{IP: net.IPv4(192, 168, 1, 20), Mask: net.CIDRMask(24, 32)}}, nil
			}
			if got := p.at(t.Context()); got != tt.want {
				t.Errorf("at = %q, muốn %q", got, tt.want)
			}
		})
	}
}

// Tên được hỏi lại mười phút một lần, và một lần DNS chết không xoá câu trả lời đã có.
func TestCopyPlace_Remembers(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		asked, dead := 0, false
		p := newCopyPlace("kho.lab:8334")
		p.own = func() ([]net.Addr, error) { return nil, nil }
		p.resolve = func(context.Context, string) ([]netip.Addr, error) {
			asked++
			if dead {
				return nil, errors.New("no such host")
			}
			return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil
		}
		for range 3 {
			if got := p.at(t.Context()); got != audit.PlaceElsewhere || asked != 1 {
				t.Fatalf("at = %q sau %d lần hỏi", got, asked)
			}
			time.Sleep(time.Minute)
		}
		dead = true
		time.Sleep(placeEvery)
		if got := p.at(t.Context()); got != audit.PlaceElsewhere || asked != 2 {
			t.Errorf("DNS chết: at = %q sau %d lần hỏi", got, asked)
		}
	})
}
