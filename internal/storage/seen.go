package storage

import (
	"context"
	"crypto/rand"
	"fmt"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
)

// Tệp này là phần ClickHouse của "lần đầu thấy" (ADR-0061, LLD 14 mục 3.1, 3.2 và 4.2): biểu thức khoá của từng loại,
// và các câu mà việc first-seen của jobs chạy trên bảng first_seen. Chạy bằng tài khoản siem_lookup_writer, tài khoản chỉ
// đọc được tám cột của events (ADR-0061). Gói không quyết lát nào, lúc nào: việc đó của internal/detect.

// seenKeyMax là độ dài tối đa của một khoá, tính bằng byte. Tên miền, tên người hay đường dẫn do người gửi log viết dài
// hơn thế bị cắt, để một dòng bảng không lớn theo ý họ.
const seenKeyMax = "512"

// seenKey dựng biểu thức ClickHouse tính khoá của một sự kiện cho loại kind trên các cột của bảng events; rỗng là sự kiện
// không có khoá loại đó. Việc gom và câu tra lần đầu thấy PHẢI dùng đúng hàm này: hai biểu thức lệch nhau một chút là
// mọi giá trị đã thấy thành "mới".
//
//   - domain: viết thường, bỏ một dấu chấm cuối, cùng cách với khoá tên miền của bảng tra.
//   - dst_ip: rỗng khi không có địa chỉ (::), không thì dạng chữ của cột IPv6 (IPv4 ra ::ffff:a.b.c.d).
//   - file_hash: cột file_sha256.
//   - user_ip: rỗng khi thiếu tên hay địa chỉ, không thì tên viết thường, byte 0x1f, địa chỉ nguồn. 0x1f không xuất hiện
//     trong tên người dùng hợp lệ nên hai vế không lẫn vào nhau.
func seenKey(kind query.SeenKind) string {
	var expr string
	switch kind {
	case query.SeenDomain:
		expr = "lower(if(endsWith(dns_query, '.'), substring(dns_query, 1, length(dns_query) - 1), dns_query))"
	case query.SeenDstIP:
		expr = "if(dst_ip = toIPv6('::'), '', toString(dst_ip))"
	case query.SeenFileHash:
		expr = "file_sha256"
	case query.SeenUserIP:
		expr = "if(user_name = '' OR src_ip = toIPv6('::'), '', concat(lower(user_name), '\\x1f', toString(src_ip)))"
	default:
		panic("seen key of an unknown kind") // lỗi lập trình: loại chỉ đến từ query.SeenKinds và bảng tên của câu
	}
	return "substring(" + expr + ", 1, " + seenKeyMax + ")"
}

// SeenTable ghi bảng first_seen. Dùng chung pool kết nối của Lookups sinh ra nó, nên đóng cùng nó; dùng được từ nhiều
// goroutine.
type SeenTable struct {
	reader *chquery.Client
	writer *chquery.Inserter
}

// Seen trả cửa ghi bảng first_seen trên cùng tài khoản và kết nối với bản sao bảng tra: hai việc nền cùng của jobs,
// không thêm bí mật hay pool nào.
func (l *Lookups) Seen() *SeenTable { return &SeenTable{reader: l.reader, writer: l.writer} }

// Status trả giờ của ClickHouse (đồng hồ của ingest_time và của mọi mốc gom) và việc bảng còn dòng _since/_init hay
// không. Không còn trong khi việc gom đã từng chạy nghĩa là bảng đã mất, như sau khi khôi phục từ bản lưu (bản lưu không
// có bảng này). Chặn tới khi kho trả lời hay ctx huỷ.
func (s *SeenTable) Status(ctx context.Context) (now time.Time, marked bool, err error) {
	var p chquery.Params
	p.String("kind", query.SeenMarkSince)
	p.String("key", query.SeenInit)
	var n uint64
	err = s.one(ctx, "SELECT now64(3, 'UTC'), count() FROM first_seen WHERE kind = {kind:String} AND key = {key:String}",
		&p, &now, &n)
	if err != nil {
		return time.Time{}, false, fmt.Errorf("read the first-seen start mark: %w", err)
	}
	return now.UTC(), n > 0, nil
}

// Oldest trả giờ nhận sớm nhất của sự kiện đang giữ, đáy của gom bù; ok = false khi kho chưa có sự kiện nào. Câu chỉ đọc
// thống kê của các phần (received_at nằm trong khoá phân vùng), không quét bảng.
func (s *SeenTable) Oldest(ctx context.Context) (oldest time.Time, ok bool, err error) {
	var n uint64
	if err := s.one(ctx, "SELECT min(received_at), count() FROM events", nil, &oldest, &n); err != nil {
		return time.Time{}, false, fmt.Errorf("find the oldest stored event: %w", err)
	}
	return oldest.UTC(), n > 0, nil
}

// GatherKeys ghi khoá của các loại slice.Kinds lấy từ sự kiện trong lát vào first_seen, mỗi khoá một dòng mang giờ nhận
// sớm và muộn nhất trong lát, và trả số dòng đã ghi. Mỗi loại ghi tối đa slice.Limit khoá, khoá hay gặp trước; ghi đủ
// Limit nghĩa là có thể đã cắt, và người gọi chia đôi lát. Nguồn findings và audit không được đếm: đó là dữ liệu của
// chính siem-go.
//
// Câu có trần bộ nhớ và tràn ra đĩa, chạy hai luồng, để không tranh máy với đường ghi. Hạn thời gian đi theo ctx. Gom lại
// một lát đã gom chỉ thêm dòng trùng khoá, không đổi min và max (INV-08), nên mỗi lần ghi mang một token mới: không để
// máy chủ bỏ lần gom lại, như sau khi người vận hành xoá dòng của bảng.
func (s *SeenTable) GatherKeys(ctx context.Context, slice query.SeenSlice) (uint64, error) {
	if len(slice.Kinds) == 0 {
		return 0, nil
	}
	keys := make([]string, len(slice.Kinds))
	for i, k := range slice.Kinds {
		keys[i] = "('" + k.String() + "', " + seenKey(k) + ")" // tên loại lấy từ bảng cố định, không từ dữ liệu
	}
	where, params := seenWhere(slice)
	params.Uint("limit", uint64(slice.Limit)) //nolint:gosec // G115: người gọi đưa một số dương
	// optimize_functions_to_subcolumns = 0: không có nó, ClickHouse 26.8 đổi dns_query != '' thành đọc .size của cột, mà
	// quyền theo cột của tài khoản này không kể cột con đó, và câu bị từ chối.
	written, err := s.writer.InsertSelect(ctx, "INSERT INTO first_seen "+
		"SELECT kv.1, kv.2, min(received_at), max(received_at) "+
		"FROM (SELECT received_at, arrayJoin(["+strings.Join(keys, ", ")+"]) AS kv FROM events"+where+") "+
		"WHERE kv.2 != '' GROUP BY kv.1, kv.2 ORDER BY kv.1, count() DESC, kv.2 LIMIT {limit:UInt64} BY kv.1 "+
		"SETTINGS max_threads = 2, max_memory_usage = 1000000000, max_bytes_before_external_group_by = 500000000, "+
		"optimize_functions_to_subcolumns = 0", params, "first-seen-"+rand.Text())
	if err != nil {
		return 0, fmt.Errorf("gather first-seen keys: %w", readError(err))
	}
	return written, nil
}

// GatherSince ghi, cho mỗi loại có khoá trong lát, dòng _since/<loại> mang giờ nhận sớm nhất của sự kiện có khoá loại đó:
// lịch sử của loại bắt đầu từ đó. Chạy SAU GatherKeys của cùng lát, để _since không bao giờ lùi trước khi khoá đã ở trong
// bảng: chết giữa hai câu thì chỉ "chưa biết" lâu hơn. Viết cho đủ bốn loại, kể cả loại đang đầy.
func (s *SeenTable) GatherSince(ctx context.Context, slice query.SeenSlice) error {
	kinds := query.SeenKinds()
	mins := make([]string, len(kinds))
	for i, k := range kinds {
		mins[i] = "('" + k.String() + "', minIfOrNull(received_at, " + seenKey(k) + " != ''))"
	}
	where, params := seenWhere(slice)
	params.String("since", query.SeenMarkSince)
	_, err := s.writer.InsertSelect(ctx, "INSERT INTO first_seen "+
		"SELECT {since:String}, s.1, assumeNotNull(s.2), now64(3, 'UTC') "+
		"FROM (SELECT arrayJoin(["+strings.Join(mins, ", ")+"]) AS s FROM events"+where+") WHERE s.2 IS NOT NULL "+
		"SETTINGS max_threads = 2, optimize_functions_to_subcolumns = 0", params, "first-seen-"+rand.Text())
	if err != nil {
		return fmt.Errorf("record where the first-seen history starts: %w", readError(err))
	}
	return nil
}

// seenWhere dựng phần WHERE chung của hai câu gom: khoảng [From, To) theo ingest_time hay received_at, bỏ dữ liệu của
// chính siem-go. Trả cả tham số của hai mốc.
func seenWhere(slice query.SeenSlice) (string, *chquery.Params) {
	column := "ingest_time"
	if slice.ByReceived {
		column = "received_at"
	}
	params := new(chquery.Params)
	params.Time("from", slice.Range.From)
	params.Time("to", slice.Range.To)
	return " WHERE " + column + " >= {from:DateTime64(3, 'UTC')} AND " + column + " < {to:DateTime64(3, 'UTC')}" +
		" AND source_id NOT IN ('" + query.FindingsSource + "', '" + query.AuditSource + "')", params
}

// Start ghi dòng _since/_init mang giờ at: từ đây bảng được coi là đang có việc gom. Chỉ gọi khi bắt đầu gom từ đầu; đây
// là câu duy nhất tạo ra dòng đó.
func (s *SeenTable) Start(ctx context.Context, at time.Time) error {
	return s.insertMarks(ctx, []query.SeenMark{{Kind: query.SeenMarkSince, Key: query.SeenInit, First: at, Last: at}}, "")
}

// Mark ghi các dòng mốc trong một câu, để một lượt chỉ thêm một phần vào bảng, và CHỈ khi bảng còn dòng _since/_init.
// Bảng bị xoá giữa một lượt đang gom thì lượt đó không dựng lại dòng mốc nào: lượt sau thấy bảng đã mất mà gom lại từ
// đầu, thay vì tin một _init hay _ready vừa được ghi vào bảng rỗng và coi mọi giá trị cũ là "mới".
func (s *SeenTable) Mark(ctx context.Context, marks []query.SeenMark) error {
	return s.insertMarks(ctx, marks, " WHERE (SELECT count() FROM first_seen WHERE kind = '"+query.SeenMarkSince+
		"' AND key = '"+query.SeenInit+"') > 0")
}

// insertMarks ghi marks bằng một câu INSERT … SELECT trên bốn mảng tham số; condition là mệnh đề WHERE viết sẵn (chỉ từ
// hằng số của mã), rỗng là ghi không điều kiện.
func (s *SeenTable) insertMarks(ctx context.Context, marks []query.SeenMark, condition string) error {
	if len(marks) == 0 {
		return nil
	}
	kinds, keys := make([]string, len(marks)), make([]string, len(marks))
	first, last := make([]int64, len(marks)), make([]int64, len(marks))
	for i, m := range marks {
		kinds[i], keys[i], first[i], last[i] = m.Kind, m.Key, m.First.UnixMilli(), m.Last.UnixMilli()
	}
	var p chquery.Params
	p.Strings("kinds", kinds)
	p.Strings("keys", keys)
	p.Ints("first", first)
	p.Ints("last", last)
	_, err := s.writer.InsertSelect(ctx, "INSERT INTO first_seen "+
		"SELECT m.1, m.2, fromUnixTimestamp64Milli(m.3, 'UTC'), fromUnixTimestamp64Milli(m.4, 'UTC') FROM (SELECT arrayJoin("+
		"arrayZip({kinds:Array(String)}, {keys:Array(String)}, {first:Array(Int64)}, {last:Array(Int64)})) AS m)"+condition,
		&p, "first-seen-"+rand.Text())
	if err != nil {
		return fmt.Errorf("write the first-seen marks: %w", readError(err))
	}
	return nil
}

// Counts trả số dòng đang có của mỗi loại, kể cả dòng trùng khoá chưa gộp: đủ để giữ trần, và rẻ. Loại không có dòng nào
// thì vắng.
func (s *SeenTable) Counts(ctx context.Context) (map[query.SeenKind]uint64, error) {
	rows, err := s.reader.Query(ctx, "SELECT kind, count() FROM first_seen GROUP BY kind", nil)
	if err != nil {
		return nil, fmt.Errorf("count first-seen keys: %w", readError(err))
	}
	defer func() { _ = rows.Close() }()
	out := map[query.SeenKind]uint64{}
	for rows.Next() {
		var name string
		var n uint64
		if err := rows.Scan(&name, &n); err != nil {
			return nil, fmt.Errorf("count first-seen keys: %w", readError(err))
		}
		for _, k := range query.SeenKinds() {
			if k.String() == name {
				out[k] = n
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("count first-seen keys: %w", readError(err))
	}
	return out, nil
}

// one chạy một câu trả đúng một dòng và chép nó vào dest.
func (s *SeenTable) one(ctx context.Context, sql string, p *chquery.Params, dest ...any) error {
	rows, err := s.reader.Query(ctx, sql, p)
	if err != nil {
		return readError(err)
	}
	defer func() { _ = rows.Close() }()
	if rows.Next() {
		if err := rows.Scan(dest...); err != nil {
			return readError(err)
		}
	}
	return readError(rows.Err())
}
