package storage

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
)

// Tệp này là câu mà việc field-seen hỏi kho cho trang độ phủ ATT&CK (ADR-0059, LLD 13 mục 4.1): trong một quãng vừa vào
// kho, mỗi nhóm sự kiện đã mang những trường nào.

const (
	// maxSeenKeys là trần số khoá unmapped khác nhau ghi lại cho một nhóm; khoá ngoài trần không được ghi, nên luật cần
	// nó bị coi là chưa có dữ liệu (sai về phía báo thiếu).
	maxSeenKeys = 512
	// maxSeenChannels là trần số kênh khác nhau cho một nguồn, parser và lớp. Giữ các kênh có nhiều sự kiện nhất: tên
	// kênh do người gửi log đặt, và một trận tên rác không được đẩy kênh thật đang chảy ra ngoài.
	maxSeenChannels = 64
	// maxSeenName trùng phần chừa lại của CHECK 160 ký tự trên siem.field_seen sau tiền tố "unmapped.".
	maxSeenName = 150
)

// SeenGroup là một nhóm sự kiện vào kho trong một quãng và những trường chúng mang.
type SeenGroup struct {
	SourceID string
	Parser   string
	Class    uint32
	Channel  string   // unmapped.Channel; "" khi sự kiện không có khoá đó hay tên dài quá trần
	Fields   []string // tên như câu truy vấn gõ ("user.name", "unmapped.EventID"), mỗi tên một lần
	LastSeen time.Time
}

// seenColumns trả các trường có cột mà một sự kiện có thể thiếu, cùng điều kiện SQL "sự kiện mang trường này". Điều kiện
// lấy từ chính bộ dịch câu tìm (translator.has), nên "đã thấy" ở trang độ phủ và "user.name=*" ở ô tìm cùng một nghĩa.
// parser bị bỏ vì nó là khoá của nhóm.
func seenColumns() (names, conditions []string) {
	for _, f := range query.Fields() {
		if !f.MayBeMissing() || f == query.FieldParser {
			continue
		}
		var t translator
		cond, _ := t.has(&query.Has{Field: f}) // trường có cột: không tạo tham số nào
		names, conditions = append(names, f.String()), append(conditions, cond)
	}
	return names, conditions
}

// fieldsSeenSQL dựng câu của FieldsSeen; conditions là các điều kiện của seenColumns, theo đúng thứ tự cột kết quả.
//
// Lọc theo ingest_time chứ không theo time: cái cần biết là nguồn có đang gửi trường đó không, và log tới muộn cũng là
// đang gửi; idx_ingest_time bỏ qua mọi khối ngoài quãng. Tín hiệu (source_id 'findings') không phải log của nguồn nào.
// Không bỏ trùng: hai bản của một sự kiện mang cùng trường.
func fieldsSeenSQL(conditions []string) string {
	var b strings.Builder
	channel := "JSONExtractString(unmapped_json, 'Channel')"
	fmt.Fprintf(&b, "SELECT source_id, parser, class_uid, if(lengthUTF8(%[1]s) <= %[2]d, %[1]s, '') AS channel,\n"+
		" max(ingest_time), groupUniqArrayArray(%[3]d)(JSONExtractKeys(unmapped_json))", channel, maxSeenName, maxSeenKeys)
	for _, c := range conditions {
		b.WriteString(",\n max(" + c + ")")
	}
	b.WriteString("\nFROM events WHERE ingest_time >= {from:DateTime64(3, 'UTC')} AND ingest_time < {to:DateTime64(3, 'UTC')}" +
		" AND " + notSignal + "\nGROUP BY source_id, parser, class_uid, channel\n" +
		"ORDER BY source_id, parser, class_uid, count() DESC, channel\n")
	fmt.Fprintf(&b, "LIMIT %d BY source_id, parser, class_uid", maxSeenChannels)
	return b.String()
}

// FieldsSeen trả, cho mỗi nhóm (nguồn, parser, lớp, kênh) có sự kiện vào kho trong khoảng ingest, những trường đã thấy
// và giờ vào kho mới nhất. Nhóm xếp theo nguồn, parser, lớp. Khoá unmapped dài quá trần bị bỏ; một nhóm chỉ giữ 512 khoá
// đầu tiên kho gặp.
//
// Chặn tới khi đọc xong, hết hạn hay ctx bị huỷ. Quãng càng dài càng phải đọc nhiều dòng và giải JSON nhiều, nên người
// gọi chia nhỏ (việc field-seen: tối đa một giờ một lần). An toàn khi gọi đồng thời.
func (e *Events) FieldsSeen(ctx context.Context, ingest query.TimeRange) ([]SeenGroup, error) {
	names, conditions := seenColumns()
	params := new(chquery.Params)
	params.Time("from", ingest.From)
	params.Time("to", ingest.To)
	var (
		g       SeenGroup
		keys    []string
		present = make([]uint8, len(names))
		out     []SeenGroup
	)
	dest := []any{&g.SourceID, &g.Parser, &g.Class, &g.Channel, &g.LastSeen, &keys}
	for i := range present {
		dest = append(dest, &present[i])
	}
	err := e.each(ctx, fieldsSeenSQL(conditions), params, dest, func() {
		row := g
		row.LastSeen = g.LastSeen.UTC()
		row.Fields = make([]string, 0, len(keys)+len(names))
		for i, p := range present {
			if p != 0 {
				row.Fields = append(row.Fields, names[i])
			}
		}
		for _, k := range keys {
			// Khoá rỗng không câu nào gọi tên được.
			if k != "" && len(k) <= maxSeenName {
				row.Fields = append(row.Fields, "unmapped."+k)
			}
		}
		out = append(out, row)
		keys = nil // Scan lượt sau phải cấp mảng mới, không viết đè mảng của nhóm này
	})
	if err != nil {
		return nil, fmt.Errorf("read the fields seen in the warehouse: %w", err)
	}
	return out, nil
}
