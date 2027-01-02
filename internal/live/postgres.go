package live

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
)

// keptRows là tuổi mà một dòng cũ bị xoá. Dài hơn expiry nhiều, để người vận hành còn thấy bản nào vừa chết.
const keptRows = time.Hour

// errForeign: postgres.dsn trỏ vào database chưa cài, hay của bản cài khác. Không ghi gì vào đó: dòng của ta làm bên kia đếm
// dư. Ai khác trong tiến trình (bản chụp nguồn, việc nền) sẽ tắt tiến trình vì cùng lý do.
var errForeign = errors.New("this database does not belong to this installation")

// DB là phần của pgxpool.Pool mà ReadIngests cần.
type DB interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// board là chỗ các bản ghi nhịp và đếm nhau. Sản phẩm dùng postgres; test dùng một bảng giả, để cho PostgreSQL chết và sống
// lại trong thời gian giả.
type board interface {
	// beat ghi nhịp của me rồi đếm các bản còn hạn của từng target. replace: xoá cả dòng của lần chạy trước cùng tên. now là giờ
	// của PostgreSQL lúc đếm. Lỗi nghĩa là không tin được gì, kể cả khi phần ghi có thể đã vào.
	beat(ctx context.Context, me row, replace bool) (now time.Time, counts [targets]int, err error)
	// leave xoá nhịp của bản id.
	leave(ctx context.Context, id uuid.UUID) error
}

// row là các dòng của một tiến trình trong siem.instances: mỗi target một dòng, cùng id và tên.
type row struct {
	id      uuid.UUID
	name    string
	targets []string
}

// postgres là board thật, trên siem.instances. Mọi giờ trong các câu là now() của PostgreSQL, nên đồng hồ các máy lệch nhau
// không đổi kết quả.
type postgres struct {
	pool    *pgxpool.Pool
	install uuid.UUID
}

// beat cài board bằng một giao dịch: ghi và đếm cùng thành công hay cùng hỏng, nên một PostgreSQL chỉ còn đọc được coi như đã
// chết thay vì cho ra một số đếm thiếu chính các bản đang hỏi. Chặn tới khi xong hay ctx huỷ.
func (p postgres) beat(ctx context.Context, me row, replace bool) (now time.Time, counts [targets]int, err error) {
	err = pgdb.Transact(ctx, p.pool, func(tx pgx.Tx) error {
		if replace { // cũng là lần đụng đầu tiên vào database này
			stored, found, err := install.Load(ctx, tx)
			if err != nil {
				return err
			}
			if !found || stored.ID != p.install {
				return errForeign
			}
			if _, err := tx.Exec(ctx, "DELETE FROM siem.instances WHERE name = $1 AND target = ANY($2) AND instance_id <> $3",
				me.name, me.targets, me.id); err != nil {
				return fmt.Errorf("remove the previous run: %w", err)
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO siem.instances (instance_id, target, name)
			SELECT $1, t, $3 FROM unnest($2::text[]) AS t
			ON CONFLICT (instance_id, target) DO UPDATE SET last_seen = now()`, me.id, me.targets, me.name); err != nil {
			return fmt.Errorf("write heartbeat: %w", err)
		}
		// Dòng ở tương lai sinh ra khi đồng hồ PostgreSQL chạy lùi, hay khi khôi phục bản sao lưu sang máy có giờ chậm hơn.
		if _, err := tx.Exec(ctx, "DELETE FROM siem.instances WHERE last_seen NOT BETWEEN now() - $1::interval AND now() + $1::interval",
			keptRows); err != nil {
			return fmt.Errorf("remove old heartbeats: %w", err)
		}
		// Chặn cả phía tương lai, không thì một bản đã chết được đếm tới khi giờ đuổi kịp dòng của nó. Nới đúng expiry vì nhịp của
		// bản khác có thể bắt đầu sau giao dịch này mà xong trước câu đếm.
		err := tx.QueryRow(ctx, `SELECT now(), count(*) FILTER (WHERE target = 'ingest'), count(*) FILTER (WHERE target = 'normalizer'),
				count(*) FILTER (WHERE target = 'jobs')
			FROM siem.instances WHERE last_seen BETWEEN now() - $1::interval AND now() + $1::interval`, expiry).
			Scan(&now, &counts[0], &counts[1], &counts[2])
		if err != nil {
			return fmt.Errorf("count heartbeats: %w", err)
		}
		return nil
	})
	return now, counts, err
}

// leave cài board.
func (p postgres) leave(ctx context.Context, id uuid.UUID) error {
	_, err := p.pool.Exec(ctx, "DELETE FROM siem.instances WHERE instance_id = $1", id)
	return err
}

// ReadIngests đếm các ingest có nhịp trong 15 giây gần nhất, cho trang nguồn của api: api không ghi nhịp nên không có
// Counter, và chạy bằng siem_api, role chỉ đọc được bảng này. Đây là số đếm thẳng lúc hỏi: có thể là 0 khi không ingest nào
// sống, và thấp hơn số các ingest đang dùng trong 15 giây sau khi PostgreSQL sống lại.
func ReadIngests(ctx context.Context, db DB) (int, error) {
	var n int
	err := db.QueryRow(ctx, `SELECT count(*) FROM siem.instances
		WHERE target = 'ingest' AND last_seen BETWEEN now() - $1::interval AND now() + $1::interval`, expiry).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count running ingest instances: %w", err)
	}
	return n, nil
}
