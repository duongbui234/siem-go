package source

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
)

// Phần PostgreSQL của syslog không mã hoá (LLD 10 mục 3.11 và 4): bảng địa chỉ đã khai, và bảng địa chỉ lạ đang gửi
// tới. Bảng địa chỉ đi vào bản chụp cùng nguồn và danh tính, nên ghi nó đi qua Store.write (tăng phiên bản 'sources').
// Bảng địa chỉ lạ chỉ để hiển thị: tiến trình ghi nó bằng siem_app, không đụng phiên bản.

// MaxUndeclared là số địa chỉ lạ được giữ trong bảng (LLD 10 mục 5): địa chỉ UDP giả được, không có trần thì bảng lớn
// theo ý kẻ gửi.
const MaxUndeclared = 100

// Undeclared là một địa chỉ chưa khai đã gửi tới cổng Channel. Dropped là số kết nối TCP bị đóng, hay số gói UDP bị bỏ.
type Undeclared struct {
	Channel  Channel
	Address  netip.Addr
	LastSeen time.Time
	Dropped  int64
}

// AddAddress khai dải cidr trên cổng ch cho nguồn id: từ đó kết nối (hay gói) từ địa chỉ trong dải mang nguồn này, sau
// khi bản chụp tới tiến trình. cidr phải là kết quả của ParseCIDR; hàm kiểm lại để một người gọi khác không nhét được
// dải không bao giờ khớp. Lỗi: ErrBadAddress, ErrAddressTooWide, ErrBadChannel, ErrUnknownSource, ErrExists (dải đã
// khai trên cổng này, dù cho nguồn nào), ErrTooMany, và ErrCommitUnknown.
func (s *Store) AddAddress(ctx context.Context, ch Channel, cidr netip.Prefix, id string) error {
	checked, err := ParseCIDR(cidr.String())
	switch {
	case err != nil:
	case ch != ChannelSyslogTCP && ch != ChannelSyslogUDP:
		err = fmt.Errorf("%w %q: want %s or %s", ErrBadChannel, ch, ChannelSyslogTCP, ChannelSyslogUDP)
	case checked != cidr:
		// Dạng IPv4-mapped: ParseCIDR đổi được, nhưng người gọi đưa thẳng thì đã bỏ qua bước đó.
		err = fmt.Errorf("%w %s: use %s", ErrBadAddress, cidr, checked)
	default:
		err = s.write(ctx, func(tx pgx.Tx) error {
			// Đếm rồi chèn là đúng vì write đã khoá dòng phiên bản.
			var n int
			if err := tx.QueryRow(ctx, "SELECT count(*) FROM siem.source_addresses").Scan(&n); err != nil {
				return err
			}
			if n >= MaxAddresses {
				return fmt.Errorf("%w: %d address ranges", ErrTooMany, n)
			}
			_, err := tx.Exec(ctx, "INSERT INTO siem.source_addresses (channel, cidr, source_id) VALUES ($1, $2, $3)",
				string(ch), cidr, id)
			return err
		})
	}
	if err != nil {
		return fmt.Errorf("declare %s on %s for source %q: %w", cidr, ch, id, constraintError(err))
	}
	return nil
}

// RemoveAddress bỏ khai dải cidr trên cổng ch của nguồn id: sau khi bản chụp tới tiến trình, địa chỉ trong dải (mà
// không dải nào khác chứa) bị coi là lạ, và kết nối TCP đang mở bị đóng ở bản ghi kế (INV-09). Không có dải đó ở đúng
// nguồn đó là ErrNotFound: người gọi nói nguồn nào thì chỉ đụng nguồn đó.
func (s *Store) RemoveAddress(ctx context.Context, ch Channel, cidr netip.Prefix, id string) error {
	err := s.write(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "DELETE FROM siem.source_addresses WHERE channel = $1 AND cidr = $2 AND source_id = $3",
			string(ch), cidr, id)
		if err == nil && tag.RowsAffected() == 0 {
			// Trả lỗi để write không tăng phiên bản.
			err = ErrNotFound
		}
		return err
	})
	if err != nil {
		return fmt.Errorf("remove %s on %s from source %q: %w", cidr, ch, id, err)
	}
	return nil
}

// Addresses trả mọi dải đã khai, xếp theo nguồn rồi cổng rồi dải.
func (s *Store) Addresses(ctx context.Context) ([]Address, error) {
	rows, err := s.db.Query(ctx,
		"SELECT channel, cidr, source_id, created_at FROM siem.source_addresses ORDER BY source_id, channel, cidr")
	if err != nil {
		return nil, fmt.Errorf("list addresses: %w", err)
	}
	out, err := pgx.CollectRows(rows, scanAddress)
	if err != nil {
		return nil, fmt.Errorf("list addresses: %w", err)
	}
	return out, nil
}

// scanAddress đọc một dòng (channel, cidr, source_id, created_at).
func scanAddress(row pgx.CollectableRow) (Address, error) {
	var a Address
	var ch string
	err := row.Scan(&ch, &a.CIDR, &a.SourceID, &a.CreatedAt)
	a.Channel = Channel(ch)
	return a, err
}

// AddUndeclared cộng các địa chỉ lạ mà một tiến trình thấy vào bảng, rồi chỉ giữ MaxUndeclared địa chỉ gửi gần đây
// nhất. Cùng địa chỉ thì cộng Dropped và giữ LastSeen mới nhất: hai tiến trình nhận ghi không đè nhau. senders không
// được trùng cặp (Channel, Address), như bộ nhớ của cửa nhận trả ra. Chạy bằng siem_app được. Lỗi pgdb.ErrCommitUnknown:
// ghi lại có thể cộng hai lần, chấp nhận được vì đây là số để hiển thị.
func (s *Store) AddUndeclared(ctx context.Context, senders []Undeclared) error {
	if len(senders) == 0 {
		return nil
	}
	n := len(senders)
	channels, addresses := make([]string, n), make([]netip.Addr, n)
	seen, dropped := make([]time.Time, n), make([]int64, n)
	for i, u := range senders {
		channels[i], addresses[i], seen[i], dropped[i] = string(u.Channel), u.Address, u.LastSeen, u.Dropped
	}
	err := s.transact(ctx, func(tx pgx.Tx) error {
		// ORDER BY cố định thứ tự khoá dòng: hai tiến trình ghi cùng lúc không khoá chéo nhau.
		if _, err := tx.Exec(ctx, `INSERT INTO siem.undeclared_senders AS u (channel, address, last_seen, dropped)
			SELECT c, a, l, d FROM unnest($1::text[], $2::inet[], $3::timestamptz[], $4::bigint[]) AS t(c, a, l, d)
			ORDER BY c, a
			ON CONFLICT (channel, address) DO UPDATE
			SET last_seen = greatest(u.last_seen, excluded.last_seen), dropped = u.dropped + excluded.dropped`,
			channels, addresses, seen, dropped); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM siem.undeclared_senders WHERE (channel, address) IN
			(SELECT channel, address FROM siem.undeclared_senders ORDER BY last_seen DESC, channel, address OFFSET $1)`,
			MaxUndeclared)
		return err
	})
	if err != nil {
		return fmt.Errorf("add undeclared senders: %w", err)
	}
	return nil
}

// Undeclared trả các địa chỉ lạ còn gửi trong within gần nhất và đến giờ vẫn chưa được khai, mới nhất trước. Lọc "đã
// khai" ở lúc đọc thay vì xoá lúc khai: role của trang web không xoá được bảng này, và dải bị bỏ khai thì địa chỉ hiện
// lại mà không cần làm gì.
func (s *Store) Undeclared(ctx context.Context, within time.Duration) ([]Undeclared, error) {
	rows, err := s.db.Query(ctx, `SELECT channel, host(address), last_seen, dropped FROM siem.undeclared_senders AS u
		WHERE last_seen > now() - $1::interval
		  AND NOT EXISTS (SELECT FROM siem.source_addresses AS a WHERE a.channel = u.channel AND u.address <<= a.cidr)
		ORDER BY last_seen DESC, channel, address LIMIT $2`, within, MaxUndeclared)
	if err != nil {
		return nil, fmt.Errorf("list undeclared senders: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Undeclared, error) {
		var u Undeclared
		var ch, addr string
		if err := row.Scan(&ch, &addr, &u.LastSeen, &u.Dropped); err != nil {
			return Undeclared{}, err
		}
		u.Channel = Channel(ch)
		var err error
		if u.Address, err = netip.ParseAddr(addr); err != nil {
			return Undeclared{}, errors.New("siem.undeclared_senders holds an unreadable address")
		}
		return u, nil
	})
	if err != nil {
		return nil, fmt.Errorf("list undeclared senders: %w", err)
	}
	return out, nil
}
