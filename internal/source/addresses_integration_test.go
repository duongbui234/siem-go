//go:build integration

package source_test

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/source"
)

// Seam: phần địa chỉ của source.Store trên PostgreSQL thật (LLD 10 mục 3.11 và 4). Tra dải hẹp nhất thử ở
// address_test.go; ở đây thử những gì chỉ bảng thật trả lời được: ràng buộc, trần, số phiên bản, quyền của role.

// TestStore_Addresses_T35: khai và bỏ khai địa chỉ. Mỗi lần ghi được tăng phiên bản 'sources' đúng một, lần bị từ chối
// không tăng; trùng dải trên cùng cổng, nguồn lạ, dải quá rộng và cổng lạ bị từ chối bằng lỗi canh gác; bỏ khai phải
// đúng cả nguồn.
func TestStore_Addresses_T35(t *testing.T) {
	t.Parallel()
	admin := testkit.MigratedPostgres(t)
	conn := connect(t, admin)
	store := source.NewStore(conn, parsers)
	for _, id := range []string{"bastion", "router"} {
		if err := store.CreateSource(t.Context(), source.Source{ID: id, Parser: "sshd", Timezone: "UTC"}); err != nil {
			t.Fatal(err)
		}
	}
	host := netip.MustParsePrefix("10.1.2.3/32")
	before := count(t, conn, versionQuery)
	if err := store.AddAddress(t.Context(), source.ChannelSyslogTCP, host, "router"); err != nil {
		t.Fatal(err)
	}
	// Cùng dải trên cổng kia là một danh tính khác, được khai riêng.
	if err := store.AddAddress(t.Context(), source.ChannelSyslogUDP, host, "bastion"); err != nil {
		t.Fatal(err)
	}
	if err := store.AddAddress(t.Context(), source.ChannelSyslogTCP, netip.MustParsePrefix("2001:db8::/32"), "bastion"); err != nil {
		t.Fatal(err)
	}
	if got := count(t, conn, versionQuery); got != before+3 {
		t.Errorf("phiên bản sau ba lần khai = %d, muốn %d", got, before+3)
	}

	refused := []struct {
		name string
		ch   source.Channel
		cidr string
		id   string
		want error
	}{
		{name: "dải đã khai cho nguồn khác", ch: source.ChannelSyslogTCP, cidr: "10.1.2.3/32", id: "bastion", want: source.ErrExists},
		{name: "nguồn lạ", ch: source.ChannelSyslogTCP, cidr: "10.9.9.9/32", id: "nobody", want: source.ErrUnknownSource},
		{name: "quá rộng", ch: source.ChannelSyslogTCP, cidr: "10.0.0.0/7", id: "router", want: source.ErrAddressTooWide},
		{name: "quá rộng, IPv6", ch: source.ChannelSyslogTCP, cidr: "2001::/16", id: "router", want: source.ErrAddressTooWide},
		{name: "cổng lạ", ch: "syslog_tls", cidr: "10.9.9.9/32", id: "router", want: source.ErrBadChannel},
		{name: "dạng IPv4-mapped không qua ParseCIDR", ch: source.ChannelSyslogTCP, cidr: "::ffff:10.9.9.9/128", id: "router", want: source.ErrBadAddress},
	}
	for _, tt := range refused {
		err := store.AddAddress(t.Context(), tt.ch, netip.MustParsePrefix(tt.cidr), tt.id)
		if !errors.Is(err, tt.want) {
			t.Errorf("%s: lỗi %v, muốn %v", tt.name, err, tt.want)
		}
	}
	if err := store.RemoveAddress(t.Context(), source.ChannelSyslogTCP, host, "bastion"); !errors.Is(err, source.ErrNotFound) {
		t.Errorf("bỏ khai của nguồn khác: %v, muốn ErrNotFound", err)
	}
	if got := count(t, conn, versionQuery); got != before+3 {
		t.Errorf("phiên bản sau các lần bị từ chối = %d, muốn %d", got, before+3)
	}

	got, err := store.Addresses(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	want := []source.Address{
		{Channel: source.ChannelSyslogTCP, CIDR: netip.MustParsePrefix("2001:db8::/32"), SourceID: "bastion"},
		{Channel: source.ChannelSyslogUDP, CIDR: host, SourceID: "bastion"},
		{Channel: source.ChannelSyslogTCP, CIDR: host, SourceID: "router"},
	}
	if diff := cmp.Diff(want, got, cmpopts.EquateComparable(netip.Prefix{}), cmpopts.IgnoreFields(source.Address{}, "CreatedAt")); diff != "" {
		t.Errorf("bảng địa chỉ (-muốn +nhận):\n%s", diff)
	}

	if err := store.RemoveAddress(t.Context(), source.ChannelSyslogTCP, host, "router"); err != nil {
		t.Fatal(err)
	}
	if err := store.RemoveAddress(t.Context(), source.ChannelSyslogTCP, host, "router"); !errors.Is(err, source.ErrNotFound) {
		t.Errorf("bỏ khai lần hai: %v, muốn ErrNotFound", err)
	}
	if got := count(t, conn, versionQuery); got != before+4 {
		t.Errorf("phiên bản sau khi bỏ khai = %d, muốn %d", got, before+4)
	}

	// Trần số dải: bảng đi vào bản chụp nên phải có cỡ biết trước (INV-10: chạm trần thì nói).
	if _, err := conn.Exec(t.Context(), `INSERT INTO siem.source_addresses (channel, cidr, source_id)
		SELECT 'syslog_udp', set_masklen(('10.' || (i / 256) || '.' || (i % 256) || '.0')::inet, 32)::cidr, 'router'
		FROM generate_series(0, $1 - 1) AS i`, source.MaxAddresses-2); err != nil {
		t.Fatal(err)
	}
	if err := store.AddAddress(t.Context(), source.ChannelSyslogTCP, netip.MustParsePrefix("192.0.2.1/32"), "router"); !errors.Is(err, source.ErrTooMany) {
		t.Errorf("quá trần: %v, muốn ErrTooMany", err)
	}
}

// TestStore_AddressRole_T05: tiến trình (siem_app) đọc được bảng địa chỉ nhưng không khai hay bỏ khai được, nên chiếm
// được cửa nhận cũng không tự cho một địa chỉ làm nguồn.
func TestStore_AddressRole_T05(t *testing.T) {
	t.Parallel()
	admin := testkit.MigratedPostgres(t)
	app := connect(t, testkit.PostgresDSNAs(t, admin, "siem_app", testkit.PostgresServicePassword))
	if _, err := app.Exec(t.Context(), "SELECT * FROM siem.source_addresses"); err != nil {
		t.Errorf("siem_app đọc: %v", err)
	}
	for _, stmt := range []string{
		"INSERT INTO siem.source_addresses (channel, cidr, source_id) VALUES ('syslog_tcp', '10.0.0.1/32', 'x')",
		"UPDATE siem.source_addresses SET source_id = 'x'",
		"DELETE FROM siem.source_addresses",
	} {
		_, err := app.Exec(t.Context(), stmt)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Errorf("siem_app: %s: lỗi %v, muốn SQLSTATE 42501", stmt, err)
		}
	}
}

// TestStore_Undeclared_T35: tiến trình ghi địa chỉ lạ bằng siem_app. Cùng địa chỉ thì cộng số và giữ lần thấy mới nhất;
// bảng chỉ giữ MaxUndeclared địa chỉ gửi gần đây nhất; địa chỉ đã khai rồi, hay lâu không gửi, không còn hiện.
func TestStore_Undeclared_T35(t *testing.T) {
	t.Parallel()
	admin := testkit.MigratedPostgres(t)
	adminConn := connect(t, admin)
	app := source.NewStore(connect(t, testkit.PostgresDSNAs(t, admin, "siem_app", testkit.PostgresServicePassword)), nil)
	api := source.NewStore(connect(t, testkit.PostgresDSNAs(t, admin, "siem_api", testkit.PostgresServicePassword)), parsers)
	if err := api.CreateSource(t.Context(), bastion); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond) // độ phân giải của timestamptz
	seen := func(ch source.Channel, addr string, ago time.Duration, dropped int64) source.Undeclared {
		return source.Undeclared{Channel: ch, Address: netip.MustParseAddr(addr), LastSeen: now.Add(-ago), Dropped: dropped}
	}

	if err := app.AddUndeclared(t.Context(), nil); err != nil {
		t.Fatalf("không có gì để ghi: %v", err)
	}
	first := []source.Undeclared{
		seen(source.ChannelSyslogTCP, "192.0.2.1", time.Minute, 2),
		seen(source.ChannelSyslogTCP, "2001:db8::7", 2*time.Minute, 1),
		seen(source.ChannelSyslogUDP, "192.0.2.1", 3*time.Minute, 5),
		seen(source.ChannelSyslogTCP, "192.0.2.9", 30*24*time.Hour, 1),
	}
	if err := app.AddUndeclared(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	// Lần ghi sau mang một mốc cũ hơn (tiến trình khác ghi chậm): số cộng, mốc mới nhất được giữ.
	if err := app.AddUndeclared(t.Context(), []source.Undeclared{seen(source.ChannelSyslogTCP, "192.0.2.1", time.Hour, 3)}); err != nil {
		t.Fatal(err)
	}
	want := []source.Undeclared{
		seen(source.ChannelSyslogTCP, "192.0.2.1", time.Minute, 5),
		seen(source.ChannelSyslogTCP, "2001:db8::7", 2*time.Minute, 1),
		seen(source.ChannelSyslogUDP, "192.0.2.1", 3*time.Minute, 5),
	}
	got, err := api.Undeclared(t.Context(), 7*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(want, got, cmpopts.EquateComparable(netip.Addr{}), cmpopts.EquateApproxTime(0)); diff != "" {
		t.Errorf("địa chỉ lạ (-muốn +nhận):\n%s", diff)
	}

	// Khai một dải chứa địa chỉ trên đúng cổng đó thì nó thôi "chưa được khai"; cổng kia còn.
	if err := api.AddAddress(t.Context(), source.ChannelSyslogTCP, netip.MustParsePrefix("192.0.2.0/24"), "bastion"); err != nil {
		t.Fatal(err)
	}
	got, err = api.Undeclared(t.Context(), 7*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Address.String() != "2001:db8::7" || got[1].Channel != source.ChannelSyslogUDP {
		t.Errorf("sau khi khai = %+v", got)
	}

	// Trần: 150 địa chỉ nữa, chỉ MaxUndeclared cái mới nhất ở lại.
	many := make([]source.Undeclared, 150)
	for i := range many {
		many[i] = seen(source.ChannelSyslogUDP, netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}).String(), time.Duration(i)*time.Second, 1)
	}
	if err := app.AddUndeclared(t.Context(), many); err != nil {
		t.Fatal(err)
	}
	if n := count(t, adminConn, "SELECT count(*) FROM siem.undeclared_senders"); n != source.MaxUndeclared {
		t.Errorf("bảng có %d dòng, muốn %d", n, source.MaxUndeclared)
	}
	if n := count(t, adminConn, "SELECT count(*) FROM siem.undeclared_senders WHERE address = '198.51.100.0'"); n != 1 {
		t.Errorf("địa chỉ mới nhất không còn")
	}
	if n := count(t, adminConn, "SELECT count(*) FROM siem.undeclared_senders WHERE address = '192.0.2.9'"); n != 0 {
		t.Errorf("địa chỉ cũ nhất vẫn còn")
	}
}
