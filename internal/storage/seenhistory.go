package storage

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
)

// SeenHistory trả lịch sử lần đầu thấy của value (ADR-0061, LLD 14 mục 3.5) cho ô "seen" của trang hồ sơ, bằng tài khoản
// của câu tìm. Đây là tra khoá trên bảng first_seen, không đọc sự kiện nào.
//
//   - kind SeenDstIP: value là một địa chỉ IP; trả nhiều nhất một dòng, lần đầu và lần cuối địa chỉ đó là ĐÍCH.
//   - kind SeenUserIP: value là tên người; trả các địa chỉ nguồn người đó từng dùng, mới thấy lần đầu nhất trước, nhiều
//     nhất limit dòng, More = true khi còn.
//
// value đi vào câu bằng tham số. Địa chỉ không đọc được (hay có vùng "%eth0", thứ kho không nhận) thì trả lịch sử không
// dòng nào. Loại khác trả lỗi (không trang nào tra chúng, nên gọi tới là lỗi lập trình). Chặn tới khi kho trả lời, ctx huỷ, hay hết hạn của Events; dùng được từ nhiều
// goroutine.
func (e *Events) SeenHistory(ctx context.Context, kind query.SeenKind, value string, limit int) (query.SeenHistory, error) {
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	var p chquery.Params
	var sql string
	switch kind {
	case query.SeenDstIP:
		addr, err := netip.ParseAddr(value)
		if err != nil || addr.Zone() != "" {
			return e.seenMarks(ctx, kind, query.SeenHistory{})
		}
		p.String("value", addr.String())
		// toString(toIPv6(…)) là đúng cách seenKey viết khoá: IPv4 thành ::ffff:a.b.c.d.
		sql = "SELECT '', min(first_seen), max(last_seen) FROM first_seen WHERE kind = 'dst_ip' AND key = " +
			"toString(toIPv6({value:String})) GROUP BY key"
	case query.SeenUserIP:
		p.String("value", value)
		// lower() của kho chỉ đổi A–Z, như khi gom (seenKey), nên hai bên không lệch.
		sql = "SELECT splitByChar('\\x1f', key)[2], min(first_seen) AS first, max(last_seen) FROM first_seen WHERE " +
			"kind = 'user_ip' AND startsWith(key, concat(lower({value:String}), '\\x1f')) GROUP BY key " +
			"ORDER BY first DESC, key LIMIT {limit:UInt64}"
		p.Uint("limit", uint64(max(limit, 0))+1) //nolint:gosec // G115: không âm
	case query.SeenDomain, query.SeenFileHash: // không trang nào tra hai loại này: tệp trang chỉ nhận hai loại trên
	}
	if sql == "" {
		return query.SeenHistory{}, fmt.Errorf("no first-seen history view for kind %s", kind)
	}
	rows, err := e.client.Query(ctx, sql, &p)
	if err != nil {
		return query.SeenHistory{}, fmt.Errorf("read the first-seen history: %w", readError(err))
	}
	defer func() { _ = rows.Close() }()
	var out query.SeenHistory
	for rows.Next() {
		var key string
		var first, last time.Time
		if err := rows.Scan(&key, &first, &last); err != nil {
			return query.SeenHistory{}, fmt.Errorf("read the first-seen history: %w", readError(err))
		}
		// Địa chỉ nguồn được cất ở dạng IPv6; người đọc muốn thấy IPv4 đúng dạng của nó.
		if addr, err := netip.ParseAddr(key); err == nil {
			key = addr.Unmap().String()
		}
		if len(out.Entries) == limit {
			out.More = true
			continue
		}
		out.Entries = append(out.Entries, query.SeenEntry{Value: key, First: first.UTC(), Last: last.UTC()})
	}
	if err := rows.Err(); err != nil {
		return query.SeenHistory{}, fmt.Errorf("read the first-seen history: %w", readError(err))
	}
	return e.seenMarks(ctx, kind, out)
}

// seenMarks điền vào out mốc bắt đầu lịch sử của kind (chỉ khi gom bù đã xong, cùng điều kiện mà câu tra dùng) và việc
// bảng từng đầy ở loại đó.
func (e *Events) seenMarks(ctx context.Context, kind query.SeenKind, out query.SeenHistory) (query.SeenHistory, error) {
	var p chquery.Params
	p.String("kind", kind.String())
	rows, err := e.client.Query(ctx, "SELECT "+
		"if(countIf(kind = '"+query.SeenMarkSince+"' AND key = '"+query.SeenReady+"') = 0, toDateTime64(0, 3, 'UTC'), "+
		"minIf(first_seen, kind = '"+query.SeenMarkSince+"' AND key = {kind:String})), "+
		"countIf(kind = '"+query.SeenMarkGap+"') > 0 "+
		"FROM first_seen WHERE (kind = '"+query.SeenMarkSince+"' AND key IN ('"+query.SeenReady+"', {kind:String})) "+
		"OR (kind = '"+query.SeenMarkGap+"' AND key = {kind:String})", &p)
	if err != nil {
		return query.SeenHistory{}, fmt.Errorf("read the first-seen marks: %w", readError(err))
	}
	defer func() { _ = rows.Close() }()
	if rows.Next() {
		var since time.Time
		if err := rows.Scan(&since, &out.Gap); err != nil {
			return query.SeenHistory{}, fmt.Errorf("read the first-seen marks: %w", readError(err))
		}
		// Không dòng nào khớp thì minIf trả mốc 1970: coi như chưa có lịch sử.
		if since.Unix() > 0 {
			out.Since = since.UTC()
		}
	}
	if err := rows.Err(); err != nil {
		return query.SeenHistory{}, fmt.Errorf("read the first-seen marks: %w", readError(err))
	}
	return out, nil
}
