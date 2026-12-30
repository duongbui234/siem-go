package lookup

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Tệp này đưa các bản bảng tra tới kho sự kiện, để câu truy vấn tra được ngay trong kho (LLD 12 mục 3.10.3). jobs chạy
// một lượt Publisher mỗi vài giây: bản "loading" được ghi vào kho, kiểm đủ dòng rồi mới lên "ready"; bản đang chạy mà kho
// thiếu được tạo lại; bản không còn ai cần bị xoá, cả dictionary lẫn dòng (ADR-0054). Gói không biết kho là ClickHouse:
// nó chỉ thấy Warehouse.

// DictionaryPrefix mở đầu tên mọi bản trong kho, để việc dọn không chạm thứ khác.
const DictionaryPrefix = "lk_"

// DictionaryName là tên bản version của bảng name trong kho, "" khi bản không có dòng nào. Tên mang 12 ký tự đầu của
// băm: sau khi khôi phục PostgreSQL từ bản lưu, cùng một số bản có thể mang nội dung khác, và không có băm thì bản cũ
// còn trong kho sẽ được dùng thay mà không ai biết.
func DictionaryName(name string, version int64, sum []byte, rows int) string {
	if version == 0 || rows == 0 || len(sum) < 6 {
		return ""
	}
	return fmt.Sprintf("%s%s_v%d_%s", DictionaryPrefix, name, version, hex.EncodeToString(sum[:6]))
}

// DictionaryName là tên bản v trong kho, "" khi nó không có dòng nào.
func (v Versioned) DictionaryName() string {
	sum := v.Sum()
	return DictionaryName(v.Name(), v.Number, sum[:], v.Len())
}

// Warehouse là nơi kho sự kiện giữ bản của bảng tra. Publisher gọi nó từ một goroutine.
type Warehouse interface {
	// Dictionaries trả tên mọi bản kho đang giữ: usable là bản dùng được, failed là bản kho nạp hỏng.
	Dictionaries(ctx context.Context) (usable, failed []string, err error)
	// Write tạo, hay tạo lại, bản name từ t, và chỉ trả nil khi tra được đủ mọi dòng của t.
	Write(ctx context.Context, name string, t *Table) error
	// Drop xoá bản name; không có thì thôi.
	Drop(ctx context.Context, name string) error
	// Copies trả tên mọi bản còn dòng trong kho, kể cả bản không còn dựng được.
	Copies(ctx context.Context) ([]string, error)
	// DeleteRows xoá dòng của các bản trong names, và chỉ trả nil khi kho đã xoá xong.
	DeleteRows(ctx context.Context, names []string) error
}

// Commit chạy f trong một giao dịch PostgreSQL và ghi nhận nó khi f trả nil. jobs đưa vào đây giao dịch của quyền chạy,
// để bản đã mất quyền không đổi gì (INV-14).
type Commit func(ctx context.Context, f func(pgx.Tx) error) error

// Publisher đưa các bản bảng tra tới kho. Dùng từ một goroutine.
type Publisher struct {
	db        DB
	shipped   []Definition
	warehouse Warehouse
	log       *slog.Logger
}

// NewPublisher trả Publisher đọc bảng qua db và ghi vào warehouse.
func NewPublisher(db DB, shipped []Definition, warehouse Warehouse, log *slog.Logger) *Publisher {
	return &Publisher{db: db, shipped: slices.Clone(shipped), warehouse: warehouse, log: log}
}

// Step làm một lượt. Lỗi của một bảng không chặn bảng khác; chúng được gộp và trả về để lượt sau thử lại. Đọc
// PostgreSQL hay hỏi kho hỏng thì không xoá gì: xoá theo một danh sách đọc dở là làm mất bản đang dùng. Chặn tới khi
// xong hay ctx bị huỷ.
//
// Thứ tự đọc quan trọng: tên các bản còn dòng được đọc trước, tập bản cần giữ đọc sau (ADR-0054). Dòng của một bản chỉ
// được ghi sau khi bản đó đã nằm trong PostgreSQL, nên tên nào có dòng ở câu trước mà không nằm trong tập đọc sau thì
// thật sự đã bỏ. Đảo lại thì một bản do lượt khác ghi giữa hai câu bị coi là rác, và mất dòng mà dictionary của nó
// cần ở lần ClickHouse khởi động lại.
func (p *Publisher) Step(ctx context.Context, commit Commit) error {
	store := NewStore(p.db, p.shipped)
	held, heldErr := p.warehouse.Copies(ctx)
	wanted, err := store.wanted(ctx)
	if err != nil {
		return err
	}
	usable, failed, err := p.warehouse.Dictionaries(ctx)
	if err != nil {
		return fmt.Errorf("list the lookup copies in the event store: %w", err)
	}
	var errs []error
	if heldErr != nil {
		// Không biết bản nào còn dòng thì chỉ không dọn được; việc phát hành vẫn đi tiếp.
		errs = append(errs, fmt.Errorf("list the rows of lookup copies: %w", heldErr))
		held = nil
	}
	var keep []string
	for _, c := range wanted {
		name := c.dictionary()
		if name != "" {
			keep = append(keep, name)
		}
		switch {
		case c.loading:
			// Luôn ghi lại, kể cả khi bản đã có: bản đó có thể là của một lượt hỏng trước khi kiểm xong.
			if err := p.publish(ctx, store, commit, c); err != nil {
				errs = append(errs, err)
			}
		case c.current && name != "" && !slices.Contains(usable, name):
			// Sau nâng cấp, khôi phục, hay khi kho mất hoặc nạp hỏng bản: bản đã "ready" chỉ cần ghi lại.
			if err := p.write(ctx, store, c); err != nil {
				errs = append(errs, err)
				continue
			}
			p.log.InfoContext(ctx, "lookup copy recreated", logging.KeyLookup, c.name, logging.KeyVersion, c.version)
		}
	}
	// kept là tên các bản không được xoá dòng: bản cần giữ, và bản mà dictionary chưa xoá được (nó còn đọc dòng).
	kept := slices.Clone(keep)
	for _, name := range slices.Concat(usable, failed) {
		if strings.HasPrefix(name, DictionaryPrefix) && !slices.Contains(keep, name) {
			if err := p.warehouse.Drop(ctx, name); err != nil {
				errs = append(errs, fmt.Errorf("drop an old lookup copy: %w", err))
				kept = append(kept, name)
			}
		}
	}
	if err := p.deleteRows(ctx, held, kept); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// deleteRows xoá dòng của mọi bản trong held mà không nằm trong kept, một câu cho cả lượt.
func (p *Publisher) deleteRows(ctx context.Context, held, kept []string) error {
	stale := slices.DeleteFunc(slices.Clone(held), func(name string) bool {
		return !strings.HasPrefix(name, DictionaryPrefix) || slices.Contains(kept, name)
	})
	if len(stale) == 0 {
		return nil
	}
	if err := p.warehouse.DeleteRows(ctx, stale); err != nil {
		return fmt.Errorf("delete the rows of old lookup copies: %w", err)
	}
	p.log.InfoContext(ctx, "lookup rows deleted", logging.KeyCount, len(stale))
	return nil
}

// write đọc một bản rồi ghi nó vào kho. Bản không có dòng nào thì không có gì để ghi.
func (p *Publisher) write(ctx context.Context, store *Store, c copyOf) error {
	name := c.dictionary()
	if name == "" {
		return nil
	}
	table, err := store.version(ctx, c.name, c.version)
	if err != nil {
		return err
	}
	if err := p.warehouse.Write(ctx, name, table); err != nil {
		return fmt.Errorf("publish lookup %q version %d to the event store: %w", c.name, c.version, err)
	}
	return nil
}

// publish đưa một bản "loading" vào kho rồi cho nó chạy. Ghi hỏng thì bản ở lại "loading" và bản cũ dùng tiếp.
func (p *Publisher) publish(ctx context.Context, store *Store, commit Commit, c copyOf) error {
	if err := p.write(ctx, store, c); err != nil {
		return err
	}
	ready := false
	err := commit(ctx, func(tx pgx.Tx) error {
		var err error
		ready, err = NewStore(tx, p.shipped).Ready(ctx, c.name, c.version)
		return err
	})
	if err != nil {
		return err
	}
	if ready {
		p.log.InfoContext(ctx, "lookup version ready", logging.KeyLookup, c.name, logging.KeyVersion, c.version)
	}
	return nil
}
