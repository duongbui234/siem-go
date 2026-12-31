package storage

import (
	"strconv"
	"strings"

	"github.com/duongbui234/siem-go/internal/query"
)

// Tệp này dịch lệnh lookup first_seen_* (ADR-0061, LLD 14 mục 4.2): nối bảng first_seen vào câu đang quét hay đang gom, và
// tính hai cột known, age của từng sự kiện. Khoá của sự kiện dùng đúng seenKey mà việc gom dùng, nên "đã gom" và "đang tra"
// không lệch được.
//
// Đã chọn nối trong câu thay vì tra dictionary: bảng có tới hàng trăm triệu khoá, không nạp được vào bộ nhớ. Đã loại cách
// tra trong Go sau khi đọc: luật "tên miền mới" khi đó phải kéo mọi sự kiện DNS về máy chạy luật chỉ để bỏ gần hết.

// seenHistory là khoảng lịch sử phải có trước một sự kiện thì mới nói được giá trị của nó là mới (ADR-0034, ADR-0061).
const seenHistory = "INTERVAL 14 DAY"

// addSeen ghi nhớ một lệnh first_seen_* và đặt biểu thức của hai cột nó, để điều kiện và phép gom đọc được chúng. Phải gọi
// trước khi dịch điều kiện nào gọi tới hai cột, và câu phải có phần nối do seenJoins dựng.
//
// Cột age có hai dạng: chữ (rỗng khi chưa biết) cho phép so chữ và khoá gom, và số (NULL khi chưa biết) cho phép so với
// một hằng số, thứ mà "fs.age < 86400" cần để kho bỏ được sự kiện cũ thay vì đưa hết về Go.
func (t *translator) addSeen(l query.SeenLookup) {
	i := strconv.Itoa(len(t.seen))
	t.seen = append(t.seen, l)
	key := seenKey(l.Kind)
	// Sự kiện không có khoá: cả hai cột trống. Lịch sử chưa đủ 14 ngày trước sự kiện, hay sự kiện rơi vào quãng bảng đầy
	// (kể cả 14 ngày sau đó, vì khoá bị bỏ trong quãng đó chưa có đủ lịch sử): "no".
	known := "if(" + key + " = '', '', if(isNull(seen_since" + i + ") OR received_at < seen_since" + i + " + " + seenHistory +
		" OR (NOT isNull(seen_from" + i + ") AND received_at >= seen_from" + i + " AND received_at < seen_to" + i + " + " +
		seenHistory + "), '" + query.SeenNo + "', '" + query.SeenYes + "'))"
	// Khoá chưa có dòng nào (chưa gom tới) thì lần đầu thấy là chính sự kiện này: tuổi 0.
	age := "if(" + known + " = '" + query.SeenYes + "', dateDiff('second', least(coalesce(seen_first" + i +
		", received_at), received_at), received_at), NULL)"
	t.slot(l.Known, known)
	t.slot(l.Age, "ifNull(toString("+age+"), '')")
	if t.numbers == nil {
		t.numbers = map[query.Field]string{}
	}
	t.numbers[l.Age] = age
}

// seenJoins trả phần nối cho mọi lệnh đã addSeen, đặt ngay sau bảng hay câu con mang các cột của events. events là mệnh
// đề " WHERE …" chọn đúng những sự kiện câu đang đọc: chỉ khoá của chúng được lấy khỏi first_seen, nên phần nối không lớn
// theo cỡ bảng.
//
// Ba phần cho mỗi lệnh: lần đầu thấy của từng khoá (LEFT JOIN), mốc bắt đầu lịch sử của loại (trống khi chưa gom bù xong),
// và quãng bảng đầy. Hai phần sau đúng một dòng nên CROSS JOIN không nhân dòng.
func (t *translator) seenJoins(events string) string {
	var b strings.Builder
	for n, l := range t.seen {
		i, kind, key := strconv.Itoa(n), l.Kind.String(), seenKey(l.Kind) // tên loại lấy từ bảng cố định, không từ dữ liệu
		b.WriteString(" LEFT JOIN (SELECT key AS seen_key" + i + ", toNullable(min(first_seen)) AS seen_first" + i +
			" FROM first_seen WHERE kind = '" + kind + "' AND key IN (SELECT " + key + " FROM events" + events +
			") GROUP BY key) AS seen_keys" + i + " ON seen_key" + i + " = " + key)
		b.WriteString(" CROSS JOIN (SELECT if(countIf(key = '" + query.SeenReady + "') = 0, NULL, minIfOrNull(first_seen, key = '" +
			kind + "')) AS seen_since" + i + " FROM first_seen WHERE kind = '" + query.SeenMarkSince + "' AND key IN ('" +
			query.SeenReady + "', '" + kind + "')) AS seen_start" + i)
		b.WriteString(" CROSS JOIN (SELECT minOrNull(first_seen) AS seen_from" + i + ", maxOrNull(last_seen) AS seen_to" + i +
			" FROM first_seen WHERE kind = '" + query.SeenMarkGap + "' AND key = '" + kind + "') AS seen_full" + i)
	}
	return b.String()
}
