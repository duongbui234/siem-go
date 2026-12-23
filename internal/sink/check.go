package sink

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/sink/row"
	"github.com/duongbui234/siem-go/internal/sink/writer"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
)

const (
	// checkMinBackoff và checkMaxBackoff là giãn cách giữa hai lần hỏi kho lúc khởi động: gấp đôi
	// từ 1 giây tới 30 giây (LLD 02 mục 5). Kho đang khởi động lại thì thấy sớm, kho chết lâu thì
	// không bị hỏi dồn.
	checkMinBackoff = time.Second
	checkMaxBackoff = 30 * time.Second
	// checkTimeout là hạn một lần hỏi, để kho treo không giữ chân vòng thử lại.
	checkTimeout = 10 * time.Second
)

// fsyncSettings là ba cấu hình làm một INSERT đã trả lời thật sự nằm trên đĩa, cả lúc ghi lẫn lúc
// gộp (ADR-0037). Thiếu một cái là mất điện làm mất dòng đã commit offset.
var fsyncSettings = []string{"fsync_after_insert", "fsync_part_directory", "min_rows_to_fsync_after_merge"}

// checkStore hỏi kho tới khi nó trả lời rồi kiểm nó trước khi đọc bản ghi nào (LLD 02 mục 3.9):
// đúng database, đúng bản cài, bảng sự kiện nhân bản và có đủ fsync. Ghi vào kho sai là trộn dữ
// liệu hai bản cài hay mất dòng đã hứa, cả hai đều không sửa được sau. Kho chưa trả lời thì chờ,
// không thoát: kho khởi động chậm hơn là chuyện thường. Trả nil khi ctx bị huỷ trong lúc chờ; lỗi
// trả về làm target dừng. inspect là câu hỏi kho (chquery.Inserter.Inspect), nhận qua tham số để
// test đồng hồ giả đi được mọi nhịp chờ mà không cần máy chủ.
func (s *Service) checkStore(ctx context.Context, inspect func(context.Context, string) (chquery.StoreInfo, error)) error {
	for backoff := checkMinBackoff; ; backoff = min(backoff*2, checkMaxBackoff) {
		qctx, cancel := context.WithTimeout(ctx, checkTimeout)
		info, err := inspect(qctx, row.Table)
		cancel()
		if ctx.Err() != nil {
			return nil
		}
		if err == nil {
			s.deps.succeeded(ctx, writer.ClickHouse)
			return verifyStore(info, s.cfg.ClickHouse.Database, uuid.UUID(s.cfg.Gate.ID()))
		}
		if errclass.Of(err) != errclass.Transient {
			return fmt.Errorf("check clickhouse store: %w", err)
		}
		s.deps.failed(ctx, writer.ClickHouse, err, backoff)
		t := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil
		case <-t.C:
		}
	}
}

// verifyStore so thứ kho đang có với thứ cần để ghi, cho database và bản cài own. Lỗi nêu cả hai
// phía, để người vận hành biết gắn nhầm ổ, nhầm cấu hình hay ai đó đã sửa bảng. Hàm thuần.
func verifyStore(info chquery.StoreInfo, database string, own uuid.UUID) error {
	switch {
	case info.Engine == "":
		return fmt.Errorf("clickhouse database %s has no table %s: wrong volume or database? run siemctl migrate up", database, row.Table)
	case len(info.Installs) == 0:
		return fmt.Errorf("clickhouse database %s holds no install id, this installation is %s: wrong volume or database? run siemctl migrate up", database, own)
	case len(info.Installs) > 1 || info.Installs[0] != own:
		return fmt.Errorf("clickhouse database %s belongs to install %v, this installation is %s", database, info.Installs, own)
	}
	var missing []string
	if !strings.HasPrefix(info.Engine, "Replicated") {
		// Bảng không nhân bản bỏ qua token khối ghi: khối gửi lại thành dòng trùng.
		missing = append(missing, "a Replicated engine")
	}
	for _, name := range fsyncSettings {
		if !regexp.MustCompile(`\b` + name + ` = 1\b`).MatchString(info.Engine) {
			missing = append(missing, name+" = 1")
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("table %s.%s lacks %s, it has: %s", database, row.Table, strings.Join(missing, ", "), info.Engine)
	}
	return nil
}
