package archive

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/lease"
)

// Tệp này là mọi câu SQL lên bảng siem.archive_findings (ADR-0045, LLD 05 mục 3.12): lượt soát ghi chỗ lệch, người quản trị xác nhận
// đã xem.

const (
	// Ba câu của một lượt soát, cùng một giao dịch. $1..$3 là ba cột khoá của mọi chỗ đang lệch.
	dropFindings = `DELETE FROM siem.archive_findings AS f
WHERE NOT EXISTS (SELECT FROM unnest($1::text[], $2::text[], $3::text[]) AS t (k, kind, v)
                  WHERE f.file_key = t.k AND f.kind = t.kind AND f.version_id = t.v)`
	addFindings = `INSERT INTO siem.archive_findings (file_key, kind, version_id, why)
SELECT * FROM unnest($1::text[], $2::text[], $3::text[], $4::text[])
ON CONFLICT DO NOTHING RETURNING file_key, kind, version_id, why`
	countUnacked = `SELECT count(*) FILTER (WHERE kind = 'missing'), count(*) FILTER (WHERE kind = 'tampered')
FROM siem.archive_findings WHERE acked_at IS NULL`

	// Chưa xác nhận đứng trước: người gõ status chỉ thấy vài chục dòng đầu.
	loadFindings = `SELECT file_key, kind, version_id, why, acked_at FROM siem.archive_findings
ORDER BY acked_at IS NOT NULL, file_key, kind, version_id`

	ackFindings = `UPDATE siem.archive_findings AS f SET acked_at = now()
FROM unnest($1::text[], $2::text[], $3::text[]) AS t (k, kind, v)
WHERE f.file_key = t.k AND f.kind = t.kind AND f.version_id = t.v AND f.acked_at IS NULL`
)

// Kind là loại lệch, và cũng là sự cố mà nó mở.
type Kind string

// Hai loại lệch. Giá trị nằm trong bảng, đổi thì phải có migration.
const (
	Missing  Kind = "missing"  // không còn trên kho
	Tampered Kind = "tampered" // bị đè hay bị ẩn; bản gốc vẫn tải về được
)

// Finding là một chỗ bản lưu đang lệch. Key, Kind và Version cùng nhau nhận ra nó: phá thêm một lần thì ra một chỗ khác.
type Finding struct {
	Key     string // tên tệp, hay tên bản kê
	Kind    Kind
	Version string // phiên bản hay dấu xoá mới nhất đang che bản gốc; rỗng khi Missing
	Why     string
	AckedAt time.Time // lúc người quản trị xác nhận đã xem; zero là chưa
}

// columns tách fs thành từng cột, để cả danh sách đi trong một câu SQL.
func columns(fs []Finding) (keys, kinds, versions, whys []string) {
	keys, kinds = make([]string, len(fs)), make([]string, len(fs))
	versions, whys = make([]string, len(fs)), make([]string, len(fs))
	for i, f := range fs {
		keys[i], kinds[i], versions[i], whys[i] = f.Key, string(f.Kind), f.Version, f.Why
	}
	return keys, kinds, versions, whys
}

// unseen là số chỗ lệch chưa ai xác nhận, chia theo loại. Chỉ nó thành sự cố.
type unseen struct{ missing, tampered int }

// saveFindings làm cho bảng khớp với fs, là mọi chỗ mà lượt soát này thấy lệch: xoá dòng không còn lệch, thêm dòng mới, giữ nguyên dòng
// đã có cùng lời xác nhận của nó. Trả những dòng vừa thêm, và số dòng chưa ai xác nhận. Gọi trong Held.Tx: bản jobs khác đã nhận quyền
// thì không ghi gì. Phá cả năm bản lưu là khoảng 420.000 dòng, vẫn đi trong ba câu.
func saveFindings(ctx context.Context, tx pgx.Tx, fs []Finding) (added []Finding, left unseen, err error) {
	keys, kinds, versions, whys := columns(fs)
	if _, err := tx.Exec(ctx, dropFindings, keys, kinds, versions); err != nil {
		return nil, unseen{}, fmt.Errorf("drop settled archive findings: %w", err)
	}
	rows, err := tx.Query(ctx, addFindings, keys, kinds, versions, whys)
	if err != nil {
		return nil, unseen{}, fmt.Errorf("record archive findings: %w", err)
	}
	if added, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (f Finding, err error) {
		return f, r.Scan(&f.Key, &f.Kind, &f.Version, &f.Why)
	}); err != nil {
		return nil, unseen{}, fmt.Errorf("record archive findings: %w", err)
	}
	if err := tx.QueryRow(ctx, countUnacked).Scan(&left.missing, &left.tampered); err != nil {
		return nil, unseen{}, fmt.Errorf("count archive findings: %w", err)
	}
	return added, left, nil
}

// ReadFindings đọc mọi chỗ lệch mà lượt soát gần nhất để lại, chưa xác nhận đứng trước. siemctl dùng nó.
func ReadFindings(ctx context.Context, db lease.DB) ([]Finding, error) {
	rows, err := db.Query(ctx, loadFindings)
	if err != nil {
		return nil, fmt.Errorf("read archive findings: %w", err)
	}
	fs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (f Finding, err error) {
		var acked *time.Time
		if err := r.Scan(&f.Key, &f.Kind, &f.Version, &f.Why, &acked); err != nil {
			return f, err
		}
		if acked != nil {
			f.AckedAt = *acked
		}
		return f, nil
	})
	if err != nil {
		return nil, fmt.Errorf("read archive findings: %w", err)
	}
	return fs, nil
}

// Ack ghi rằng người quản trị đã xem đúng những chỗ trong fs, và trả số chỗ vừa được ghi. Nhận cả danh sách chứ không phải "mọi chỗ
// chưa xác nhận": lượt soát có thể ghi thêm một chỗ trong lúc người đó đang đọc, và chỗ đó chưa ai xem.
//
// Cần tài khoản quản trị. siem_app không có quyền sửa bảng này, để ai chiếm được jobs cũng không tự đóng được dấu vết của mình (T-46).
// Sự cố đóng ở lượt soát kế, không phải ở đây.
func Ack(ctx context.Context, db lease.DB, fs []Finding) (int64, error) {
	keys, kinds, versions, _ := columns(fs)
	tag, err := db.Exec(ctx, ackFindings, keys, kinds, versions)
	if err != nil {
		return 0, fmt.Errorf("acknowledge archive findings: %w", err)
	}
	return tag.RowsAffected(), nil
}
