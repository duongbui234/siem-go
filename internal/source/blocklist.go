package source

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/atomicfile"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Tệp chặn khẩn (LLD 03 mục 3.6): chặn một danh tính trên MỘT máy khi PostgreSQL chết và
// `token revoke` không ghi được. Mỗi dòng là "token <mã>" hay "cert <mã>", mã là 12 tới 64 ký tự hex
// đầu của SHA-256; dòng trống và dòng mở bằng "#" được bỏ qua. siemctl ghi nó bằng Block và Unblock,
// ingest đọc lại mỗi 5 giây qua Blocklist.
//
// Nguyên tắc: tệp hỏng không bao giờ tự bỏ chặn. Chỉ một tệp đọc trọn và đúng, hay không còn tệp,
// mới bỏ được một mã đang chặn.

const (
	// blocklistName là tên tệp trong state_dir.
	blocklistName = "blocked"
	// blocklistEvery là nhịp đọc lại tệp.
	blocklistEvery = 5 * time.Second
	// blocklistHeader đứng đầu tệp do siemctl tạo. Nhờ nó, tệp đã bỏ hết mã vẫn khác rỗng, còn tệp
	// rỗng thì chắc là bị cắt.
	blocklistHeader = "# siem-go blocklist. Edit with `siemctl token|source cert block|unblock <id> --local`.\n"
)

// ErrNotBlocked nghĩa là không có dòng chặn nào khớp mã đã đưa.
var ErrNotBlocked = errors.New("not blocked")

// BlocklistPath trả đường dẫn tệp chặn khẩn trong stateDir.
func BlocklistPath(stateDir string) string { return filepath.Join(stateDir, blocklistName) }

// blockEntry là một dòng chặn đã đọc: loại danh tính và phần đầu của mã băm, hex chữ thường.
type blockEntry struct {
	kind   Kind
	prefix string
}

// blockKey là khoá tra: loại cùng 12 ký tự hex đầu. Phần sau của mã dài hơn được so thêm.
type blockKey struct {
	kind  Kind
	short [shortLen]byte // mảng, không phải string: dựng khoá để tra không cấp phát
}

// blockSet là các mã đang chặn. Không sửa sau khi đưa vào con trỏ.
type blockSet struct {
	entries map[blockEntry]bool
	index   map[blockKey][]string
}

// newBlockSet dựng blockSet từ entries.
func newBlockSet(entries map[blockEntry]bool) *blockSet {
	s := &blockSet{entries: entries, index: map[blockKey][]string{}}
	for e := range entries {
		k := blockKey{kind: e.kind, short: [shortLen]byte([]byte(e.prefix[:shortLen]))}
		s.index[k] = append(s.index[k], e.prefix)
	}
	return s
}

// Blocklist là tệp chặn khẩn mà một tiến trình đang theo. Blocked gọi được từ nhiều goroutine; Run
// chạy đúng một lần.
type Blocklist struct {
	path    string
	log     *slog.Logger
	cur     atomic.Pointer[blockSet] // không bao giờ nil sau OpenBlocklist
	alarmed time.Time                // chỉ OpenBlocklist và goroutine của Run đụng
}

// OpenBlocklist đọc ngay tệp ở path, nên mã đã chặn có hiệu lực trước khi tiến trình nhận gì. Không
// có tệp là không chặn ai.
func OpenBlocklist(path string, log *slog.Logger) *Blocklist {
	b := &Blocklist{path: path, log: log}
	b.cur.Store(newBlockSet(map[blockEntry]bool{}))
	b.reload(context.Background()) // chưa có ctx của vòng chạy; chỉ dùng để ghi log
	return b
}

// Run đọc lại tệp mỗi 5 giây, chặn tới khi ctx huỷ.
func (b *Blocklist) Run(ctx context.Context) {
	ticker := time.NewTicker(blocklistEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			b.reload(ctx)
		}
	}
}

// Blocked báo danh tính loại k có mã băm sum đang bị chặn. Gọi ở mỗi bản ghi syslog, nên không khoá
// và không cấp phát.
func (b *Blocklist) Blocked(k Kind, sum [32]byte) bool {
	set := b.cur.Load()
	if len(set.index) == 0 {
		return false
	}
	var h [2 * len(sum)]byte
	hex.Encode(h[:], sum[:])
	for _, prefix := range set.index[blockKey{kind: k, short: [shortLen]byte(h[:shortLen])}] {
		if string(h[:len(prefix)]) == prefix { // phép so này không cấp phát chuỗi
			return true
		}
	}
	return false
}

// reload đọc tệp và thay bộ đang chặn. Không đọc được thì giữ bộ cũ; có dòng không hiểu được thì
// giữ bộ cũ và thêm các dòng đọc được. Cả hai trường hợp báo động, nhiều nhất mỗi phút một dòng.
func (b *Blocklist) reload(ctx context.Context) {
	prev := b.cur.Load()
	data, err := os.ReadFile(b.path)
	entries := map[blockEntry]bool{}
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		if b.due() {
			b.log.ErrorContext(ctx, "cannot read blocklist, keeping the blocks already in force", logging.KeyError, err)
		}
		return
	default:
		var badLine int
		entries, badLine = parseBlocklist(data)
		if badLine > 0 {
			maps.Copy(entries, prev.entries)
			if b.due() {
				b.log.ErrorContext(ctx, "damaged blocklist, keeping the blocks already in force and adding the readable lines",
					logging.KeyFile, b.path, logging.KeyLine, badLine)
			}
		}
	}
	if maps.Equal(entries, prev.entries) {
		return
	}
	b.cur.Store(newBlockSet(entries))
	// Dòng này là cách người vận hành biết lệnh chặn đã được tiến trình nhận.
	b.log.InfoContext(ctx, "blocklist in force", logging.KeyCount, len(entries))
}

// due báo đã tới lượt ghi một dòng báo động chưa, và nếu tới thì tính luôn là đã ghi: tệp hỏng nằm đó
// thì mỗi 5 giây lại gặp, nên nhiều nhất mỗi phút một dòng.
func (b *Blocklist) due() bool {
	if !b.alarmed.IsZero() && time.Since(b.alarmed) < time.Minute {
		return false
	}
	b.alarmed = time.Now()
	return true
}

// parseBlocklist đọc nội dung tệp. badLine là số của dòng không hiểu được đầu tiên, 0 khi mọi dòng
// đúng; các dòng đúng vẫn được trả. Tệp rỗng tính là hỏng ở dòng 1.
func parseBlocklist(data []byte) (entries map[blockEntry]bool, badLine int) {
	entries = map[blockEntry]bool{}
	if len(data) == 0 {
		return entries, 1
	}
	n := 0
	for line := range bytes.Lines(data) {
		n++
		e, ok, skip := parseBlockLine(string(line))
		switch {
		case ok:
			entries[e] = true
		case !skip && badLine == 0:
			badLine = n
		}
	}
	return entries, badLine
}

// parseBlockLine đọc một dòng. skip báo dòng trống hay chú thích; ok = false và skip = false là dòng
// hỏng.
func parseBlockLine(line string) (e blockEntry, ok, skip bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return blockEntry{}, false, true
	}
	fields := strings.Fields(line)
	if len(fields) != 2 || (Kind(fields[0]) != KindToken && Kind(fields[0]) != KindCert) {
		return blockEntry{}, false, false
	}
	prefix, err := parseID(fields[1])
	if err != nil {
		return blockEntry{}, false, false
	}
	return blockEntry{kind: Kind(fields[0]), prefix: prefix}, true, false
}

// BlockResult là việc Block đã làm.
type BlockResult struct {
	Added bool // false: đã chặn từ trước
	// BadLine là số của dòng hỏng đầu tiên đã có trong tệp, 0 khi tệp đúng. Dòng hỏng được giữ
	// nguyên; người vận hành nên sửa nó.
	BadLine int
}

// Block thêm một dòng chặn danh tính loại k có mã mở đầu bằng id vào tệp ở path. Thư mục của path
// phải có sẵn: tự tạo nó khi gõ nhầm state_dir là báo "đã chặn" vào chỗ không tiến trình nào đọc.
// Tệp mang quyền 0644 (chỉ có mã băm) để tiến trình đọc được cả khi lệnh chạy bằng root; thư mục
// 0700 của state_dir là phần chặn người khác. Lỗi: ErrBadID, hay lỗi đọc ghi tệp.
func Block(path string, k Kind, id string) (BlockResult, error) {
	var res BlockResult
	prefix, err := parseID(id)
	if err != nil {
		return res, fmt.Errorf("block %s: %w", k, err)
	}
	err = editBlocklist(path, func(data []byte, exists bool) ([]byte, error) {
		entries := map[blockEntry]bool{}
		if exists {
			entries, res.BadLine = parseBlocklist(data)
		}
		if entries[blockEntry{kind: k, prefix: prefix}] {
			return nil, nil // đã có: không ghi
		}
		res.Added = true
		if len(data) == 0 {
			data = []byte(blocklistHeader)
		}
		if !bytes.HasSuffix(data, []byte("\n")) {
			data = append(data, '\n')
		}
		return fmt.Appendf(data, "%s %s\n", k, prefix), nil
	})
	if err != nil {
		return BlockResult{}, fmt.Errorf("block %s %s: %w", k, id, err)
	}
	return res, nil
}

// Unblock bỏ mọi dòng chặn loại k khớp id: dòng có mã mở đầu bằng id, hay id mở đầu bằng mã của dòng.
// Tệp đang hỏng thì từ chối, vì ghi lại nó có thể làm mất một dòng chặn. Lỗi: ErrBadID, ErrNotBlocked,
// hay lỗi đọc ghi tệp.
func Unblock(path string, k Kind, id string) error {
	prefix, err := parseID(id)
	if err != nil {
		return fmt.Errorf("unblock %s: %w", k, err)
	}
	err = editBlocklist(path, func(data []byte, exists bool) ([]byte, error) {
		if !exists {
			return nil, ErrNotBlocked
		}
		if _, badLine := parseBlocklist(data); badLine > 0 {
			return nil, fmt.Errorf("line %d of %s cannot be read: fix it first, rewriting the file now could drop a block",
				badLine, path)
		}
		var kept []byte
		removed := false
		for line := range bytes.Lines(data) {
			e, ok, _ := parseBlockLine(string(line))
			if ok && e.kind == k && (strings.HasPrefix(e.prefix, prefix) || strings.HasPrefix(prefix, e.prefix)) {
				removed = true
				continue
			}
			kept = append(kept, line...)
		}
		if !removed {
			return nil, ErrNotBlocked
		}
		if len(kept) == 0 {
			kept = []byte(blocklistHeader) // tệp rỗng bị coi là hỏng và không bỏ được gì
		}
		return kept, nil
	})
	if err != nil {
		return fmt.Errorf("unblock %s %s: %w", k, id, err)
	}
	return nil
}

// editBlocklist đọc tệp chặn, đưa cho edit, và ghi lại kết quả bằng atomicfile; edit trả nil là không
// ghi. Khoá flock trên tệp ".lock" bên cạnh, để hai lệnh chạy cùng lúc không làm mất dòng của nhau;
// hệ điều hành tự nhả khoá khi tiến trình chết.
func editBlocklist(path string, edit func(data []byte, exists bool) ([]byte, error)) error {
	dir := filepath.Dir(path)
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("state_dir %s (is it the one the process uses?): %w", dir, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("state_dir %s is not a directory", dir)
	}
	// Mở chỉ đọc, quyền 0644: flock không cần quyền ghi, nên tệp khoá do root tạo vẫn dùng được khi lần
	// sau lệnh chạy bằng tài khoản của tiến trình.
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDONLY, 0o644) //nolint:gosec // G302, G304: tệp rỗng trong state_dir
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()                                    // đóng là nhả khoá
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil { //nolint:gosec // G115: file descriptor vừa mở
		return fmt.Errorf("lock %s: %w", lock.Name(), err)
	}
	data, err := os.ReadFile(path) //nolint:gosec // G304: như trên
	exists := !errors.Is(err, fs.ErrNotExist)
	if err != nil && exists {
		return err
	}
	out, err := edit(data, exists)
	if err != nil || out == nil {
		return err
	}
	return atomicfile.Write(path, out, 0o644)
}
