package app

import (
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/ingest/identity"
	"github.com/duongbui234/siem-go/internal/source"
)

// Bài nằm trong gói app (không phải app_test) vì bảng quyết định là phần nối dây riêng của app: dựng nó
// với một bản chụp giả cho đủ mọi tuổi mà không cần PostgreSQL hay đồng hồ giả.

// heldTable là bản chụp giả: bảng đang giữ và tuổi của nó; table nil là chưa có bản nào.
type heldTable struct {
	table *source.Table
	age   time.Duration
}

// Get thực hiện sourceReader.
func (h heldTable) Get() (*source.Table, time.Duration, bool) { return h.table, h.age, h.table != nil }

// Bảng ở LLD 03 mục 3.4: chặn khẩn thắng mọi thứ; chưa có bản chụp là không biết; danh tính còn dùng
// được thì nhận kể cả khi bản chụp rất cũ; đã thu hồi hay sai loại thì từ chối kể cả khi rất cũ; không
// có trong bảng thì chỉ từ chối khi bản chụp còn mới, quá 60 giây là không biết.
func TestDirectory_Verdict_INV09(t *testing.T) {
	t.Parallel()
	var (
		good    = source.Sum([]byte("good"))
		revoked = source.Sum([]byte("revoked"))
		token   = source.Sum([]byte("token-of-web"))
		blocked = source.Sum([]byte("blocked"))
		absent  = source.Sum([]byte("absent"))
	)
	identityOf := func(kind source.Kind, sum [32]byte, revokedAt time.Time) source.Identity {
		return source.Identity{Kind: kind, Sum: source.Hash(sum), SourceID: "web-01", RevokedAt: revokedAt}
	}
	table := &source.Table{Identities: map[source.Hash]source.Identity{
		source.Hash(good):    identityOf(source.KindCert, good, time.Time{}),
		source.Hash(revoked): identityOf(source.KindCert, revoked, time.Unix(1, 0)),
		source.Hash(token):   identityOf(source.KindToken, token, time.Time{}),
		source.Hash(blocked): identityOf(source.KindCert, blocked, time.Time{}),
	}}
	list := source.BlocklistPath(t.TempDir())
	if _, err := source.Block(list, source.KindCert, source.ShortID(blocked)); err != nil {
		t.Fatal(err)
	}
	blocklist := source.OpenBlocklist(list, slog.New(slog.DiscardHandler))

	const old = time.Hour
	tests := []struct {
		name    string
		held    heldTable
		kind    identity.Kind
		sum     [32]byte
		source  string
		verdict identity.Verdict
	}{
		{name: "trong tệp chặn", held: heldTable{table, 0}, kind: identity.KindCert, sum: blocked, verdict: identity.Blocked},
		{name: "trong tệp chặn, chưa có bản chụp", held: heldTable{}, kind: identity.KindCert, sum: blocked, verdict: identity.Blocked},
		{name: "chưa có bản chụp", held: heldTable{}, kind: identity.KindCert, sum: good, verdict: identity.Unsure},
		{name: "còn dùng", held: heldTable{table, 0}, kind: identity.KindCert, sum: good, source: "web-01", verdict: identity.Known},
		{name: "còn dùng, bản chụp rất cũ", held: heldTable{table, old}, kind: identity.KindCert, sum: good, source: "web-01", verdict: identity.Known},
		{name: "token còn dùng", held: heldTable{table, 0}, kind: identity.KindToken, sum: token, source: "web-01", verdict: identity.Known},
		{name: "đã thu hồi, bản chụp rất cũ", held: heldTable{table, old}, kind: identity.KindCert, sum: revoked, verdict: identity.Revoked},
		{name: "token đưa vào cửa chứng chỉ", held: heldTable{table, old}, kind: identity.KindCert, sum: token, verdict: identity.Revoked},
		{name: "chứng chỉ đưa vào cửa token", held: heldTable{table, 0}, kind: identity.KindToken, sum: good, verdict: identity.Revoked},
		{name: "quên khai loại", held: heldTable{table, 0}, sum: good, verdict: identity.Revoked},
		{name: "không có, bản chụp đúng 60 giây", held: heldTable{table, time.Minute}, kind: identity.KindCert, sum: absent, verdict: identity.Unknown},
		{name: "không có, bản chụp cũ hơn", held: heldTable{table, time.Minute + 1}, kind: identity.KindCert, sum: absent, verdict: identity.Unsure},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := &sourceDirectory{sources: tt.held, blocked: blocklist}
			got, v := d.Lookup(tt.kind, tt.sum)
			if got != tt.source || v != tt.verdict {
				t.Errorf("Lookup = %q, %v; muốn %q, %v", got, v, tt.source, tt.verdict)
			}
		})
	}
}

// TestUDP_NarrowestWins (tên theo LLD 10 mục 9) kiểm phần tra địa chỉ của directory cho cả hai cổng syslog không mã
// hoá: dải hẹp nhất thắng, địa chỉ IPv4-mapped khớp dải IPv4, địa chỉ đã khai được nhận kể cả khi bản chụp rất cũ
// (INV-15: PostgreSQL chết vẫn nhận), địa chỉ lạ chỉ bị coi là lạ khi bản chụp còn mới, và bản chụp mới thay bản cũ
// có hiệu lực ngay, không khởi động lại.
func TestUDP_NarrowestWins(t *testing.T) {
	t.Parallel()
	declared := func(ch source.Channel, cidr, id string) source.Address {
		return source.Address{Channel: ch, CIDR: netip.MustParsePrefix(cidr), SourceID: id}
	}
	table := &source.Table{Addresses: []source.Address{
		declared(source.ChannelSyslogTCP, "10.0.0.0/8", "lon"),
		declared(source.ChannelSyslogTCP, "10.1.2.3/32", "mot-may"),
		declared(source.ChannelSyslogUDP, "10.1.0.0/16", "udp"),
	}}
	blocklist := source.OpenBlocklist(source.BlocklistPath(t.TempDir()), slog.New(slog.DiscardHandler))
	const old = time.Hour
	tests := []struct {
		name    string
		held    heldTable
		channel identity.Channel
		addr    string
		source  string
		verdict identity.Verdict
	}{
		{name: "hẹp nhất", held: heldTable{table, 0}, channel: identity.ChannelSyslogTCP, addr: "10.1.2.3", source: "mot-may", verdict: identity.Known},
		{name: "dải rộng hơn", held: heldTable{table, 0}, channel: identity.ChannelSyslogTCP, addr: "10.9.9.9", source: "lon", verdict: identity.Known},
		{name: "IPv4-mapped", held: heldTable{table, 0}, channel: identity.ChannelSyslogTCP, addr: "::ffff:10.1.2.3", source: "mot-may", verdict: identity.Known},
		{name: "cổng UDP có dải riêng", held: heldTable{table, 0}, channel: identity.ChannelSyslogUDP, addr: "10.1.2.3", source: "udp", verdict: identity.Known},
		{name: "đã khai, bản chụp rất cũ", held: heldTable{table, old}, channel: identity.ChannelSyslogTCP, addr: "10.1.2.3", source: "mot-may", verdict: identity.Known},
		{name: "chưa khai, bản chụp mới", held: heldTable{table, time.Minute}, channel: identity.ChannelSyslogTCP, addr: "192.0.2.1", verdict: identity.Unknown},
		{name: "chưa khai, bản chụp cũ", held: heldTable{table, time.Minute + 1}, channel: identity.ChannelSyslogTCP, addr: "192.0.2.1", verdict: identity.Unsure},
		{name: "chưa có bản chụp", held: heldTable{}, channel: identity.ChannelSyslogTCP, addr: "10.1.2.3", verdict: identity.Unsure},
		{name: "quên khai cổng", held: heldTable{table, 0}, addr: "10.1.2.3", verdict: identity.Unknown},
		{name: "địa chỉ zero", held: heldTable{table, 0}, channel: identity.ChannelSyslogTCP, verdict: identity.Unknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := &sourceDirectory{sources: tt.held, blocked: blocklist}
			var addr netip.Addr
			if tt.addr != "" {
				addr = netip.MustParseAddr(tt.addr)
			}
			got, v := d.LookupAddr(tt.channel, addr)
			if got != tt.source || v != tt.verdict {
				t.Errorf("LookupAddr(%v, %s) = %q, %v; muốn %q, %v", tt.channel, tt.addr, got, v, tt.source, tt.verdict)
			}
		})
	}

	// Cùng một directory, bản chụp đổi: chỉ mục cũ không được dùng tiếp.
	held := &swappableTable{heldTable: heldTable{table, 0}}
	d := &sourceDirectory{sources: held, blocked: blocklist}
	addr := netip.MustParseAddr("10.1.2.3")
	if got, _ := d.LookupAddr(identity.ChannelSyslogTCP, addr); got != "mot-may" {
		t.Fatalf("trước khi đổi = %q", got)
	}
	held.heldTable = heldTable{&source.Table{Addresses: []source.Address{declared(source.ChannelSyslogTCP, "10.1.2.3/32", "moi")}}, 0}
	if got, _ := d.LookupAddr(identity.ChannelSyslogTCP, addr); got != "moi" {
		t.Errorf("sau khi đổi bản chụp = %q, muốn moi", got)
	}
}

// swappableTable là bản chụp giả mà bài đổi được giữa hai lần tra.
type swappableTable struct{ heldTable }

// Get thực hiện sourceReader.
func (s *swappableTable) Get() (*source.Table, time.Duration, bool) { return s.heldTable.Get() }

// Cửa HTTP không import source (F-20) nên băm token bằng hàm riêng: nó phải ra đúng mã siemctl lưu,
// và token siemctl sinh phải qua được phép kiểm tiền tố.
func TestDirectory_TokenSumMatchesSiemctl_T05(t *testing.T) {
	t.Parallel()
	token := source.NewToken()
	if !strings.HasPrefix(token, identity.TokenPrefix) {
		t.Errorf("token %q không mở đầu bằng %q", token[:8], identity.TokenPrefix)
	}
	if identity.TokenSum(token) != source.Sum([]byte(token)) {
		t.Error("TokenSum khác source.Sum")
	}
}

// Loaded chỉ hỏi đã có bản chụp chưa, không hỏi nó cũ tới đâu: /health của cửa HTTP không được báo ốm chỉ vì
// PostgreSQL chết (INV-15).
func TestSourceDirectory_Loaded_INV15(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		held heldTable
		want bool
	}{
		{name: "chưa có bản chụp", held: heldTable{}, want: false},
		{name: "bản chụp mới", held: heldTable{table: &source.Table{}}, want: true},
		{name: "bản chụp cũ một ngày", held: heldTable{table: &source.Table{}, age: 24 * time.Hour}, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := &sourceDirectory{sources: tt.held}
			if got := d.Loaded(); got != tt.want {
				t.Errorf("Loaded = %v, muốn %v", got, tt.want)
			}
		})
	}
}

// TestSourceDirectory_ByteLimit_INV15: cửa nhận lấy hạn mức từ bản chụp đang giữ, kể cả khi nó rất cũ vì PostgreSQL chết; chưa
// có bản chụp hay nguồn vừa bị xoá thì trả 0, số mà cửa nhận hiểu là hạn mức có sẵn. Công tắc đóng êm đi cùng đường đó.
func TestSourceDirectory_ByteLimit_INV15(t *testing.T) {
	t.Parallel()
	table := &source.Table{Sources: map[string]source.Source{
		"on": {ID: "on", MaxBytesPerSecond: 5_000_000, NoRecycle: true}, "cu": {ID: "cu"},
	}}
	for _, tt := range []struct {
		name, id string
		held     heldTable
		limit    int64
		recycle  bool
	}{
		{name: "đã khai", id: "on", held: heldTable{table, 0}, limit: 5_000_000},
		{name: "đã khai, bản chụp rất cũ", id: "on", held: heldTable{table, 24 * time.Hour}, limit: 5_000_000},
		{name: "bản chụp của bản cũ", id: "cu", held: heldTable{table, 0}, limit: source.DefaultMaxBytesPerSecond, recycle: true},
		{name: "nguồn đã xoá", id: "khac", held: heldTable{table, 0}, recycle: true},
		{name: "chưa có bản chụp", id: "on", recycle: true},
	} {
		d := &sourceDirectory{sources: tt.held}
		if limit, recycle := d.ByteLimit(tt.id), d.Recycle(tt.id); limit != tt.limit || recycle != tt.recycle {
			t.Errorf("%s: hạn mức %d, đóng êm %v; muốn %d, %v", tt.name, limit, recycle, tt.limit, tt.recycle)
		}
	}
}
