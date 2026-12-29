package app

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/storage"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
)

// api và jobs đọc ClickHouse mà không ghi vào đó, nên một ổ dữ liệu chưa gắn hay gắn nhầm không làm chúng hỏng: chúng
// chỉ đọc ra rỗng, báo không có gì, và luật im lặng. Vòng kiểm ở tệp này hỏi kho mang mã bản cài nào và dừng tiến
// trình khi không phải bản cài này (LLD 11b mục 3.12, ca nano 5). event-sink đã có bước kiểm riêng trước khi đọc bản
// ghi nào (LLD 02 mục 3.9), chặt hơn vì nó ghi.

const (
	// storeCheckFirstWait và storeCheckLongestWait là giãn cách giữa hai lần hỏi khi kho chưa trả lời được: gấp đôi từ 1 giây tới 30
	// giây, như event-sink lúc khởi động.
	storeCheckFirstWait   = time.Second
	storeCheckLongestWait = 30 * time.Second
	// storeCheckTimeout là hạn một lần hỏi, để kho treo không giữ vòng lại.
	storeCheckTimeout = 10 * time.Second
)

// installAsker trả mã bản cài kho đang giữ; found = false khi kho trả lời rằng không có database hay bảng đó. Nhận qua
// tham số để test đi được mọi nhánh bằng đồng hồ giả, không cần máy chủ.
type installAsker func(context.Context) (ids []uuid.UUID, found bool, err error)

// storeChecks dựng cho mỗi target trong selected có đọc kho một watcher của process.run. Client của mỗi watcher mở lúc
// nó chạy và đóng khi nó thoát, dùng đúng tài khoản của target: hỏi bằng tài khoản khác thì không chứng minh được
// thứ target sẽ đọc. Không có địa chỉ hay mật khẩu thì không có gì để kiểm (target đó không đụng tới kho).
func storeChecks(selected []Target, d Deps) []func(context.Context) error {
	var out []func(context.Context) error
	for _, t := range selected {
		if t.StoreAccount == nil || len(d.Config.ClickHouse.Addr) == 0 {
			continue
		}
		user, password := t.StoreAccount(d.Config)
		if password == "" {
			continue
		}
		log := d.Logger.With(logging.KeyTarget, t.Name)
		cfg := chquery.Config{
			Addr: d.Config.ClickHouse.Addr, Database: d.Config.ClickHouse.Database,
			Username: user, Password: password, Dial: d.ClickHouseDial,
		}
		own := d.Config.Install.UUID()
		out = append(out, func(ctx context.Context) error {
			client, err := chquery.OpenLazy(cfg)
			if err != nil {
				return fmt.Errorf("target %s: open the event store to check it: %w", t.Name, err)
			}
			defer func() { _ = client.Close() }()
			if err := checkStoreInstall(ctx, storage.NewEvents(client).InstallIDs, cfg.Database, own, log); err != nil {
				return fmt.Errorf("target %s: %w", t.Name, err)
			}
			return nil
		})
	}
	return out
}

// checkStoreInstall hỏi kho tới khi nó trả lời được, rồi quyết một lần: đúng mã own thì đứng chờ tới khi ctx huỷ; sai
// hay trống thì trả lỗi nêu cả hai phía, làm cả tiến trình tắt. Nó KHÔNG trả nil khi đã xác nhận xong, vì process.run
// coi một watcher trả về là lúc tắt.
//
// Kho chưa trả lời được (đang chết, sai mật khẩu, thiếu quyền) thì không chặn gì và chỉ hỏi lại giãn dần: api và jobs
// phải sống khi ClickHouse chết (ADR-0029). Lần đầu như vậy log một dòng ERROR, các lần sau im để không lấp log.
// Kho trả lời mà sai thì không chờ: chạy tiếp là chạy trên dữ liệu của bản cài khác.
func checkStoreInstall(ctx context.Context, ask installAsker, database string, own uuid.UUID, log *slog.Logger) error {
	warned := false
	for backoff := storeCheckFirstWait; ; backoff = min(backoff*2, storeCheckLongestWait) {
		qctx, cancel := context.WithTimeout(ctx, storeCheckTimeout)
		ids, found, err := ask(qctx)
		cancel()
		if ctx.Err() != nil {
			return nil
		}
		if err == nil {
			switch {
			case !found:
				return fmt.Errorf("clickhouse database %s has no install table, this installation is %s: wrong volume or database? run siemctl migrate up", database, own)
			case len(ids) == 0:
				return fmt.Errorf("clickhouse database %s holds no install id, this installation is %s: wrong volume or database? run siemctl migrate up", database, own)
			case len(ids) > 1 || ids[0] != own:
				return fmt.Errorf("clickhouse database %s belongs to install %v, this installation is %s", database, ids, own)
			}
			<-ctx.Done()
			return nil
		}
		if !warned {
			warned = true
			log.ErrorContext(ctx, "cannot verify that the event store belongs to this installation yet", logging.KeyError, err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff):
		}
	}
}
