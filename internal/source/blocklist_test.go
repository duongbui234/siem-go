package source

import (
	"context"
	"encoding/hex"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// Hai mã băm dùng cho mọi bài ở tệp này.
var (
	sumA = Sum([]byte("sgo_token-a"))
	sumB = Sum([]byte("sgo_token-b"))
)

// full trả mã đầy đủ 64 ký tự hex của sum.
func full(sum [32]byte) string { return hex.EncodeToString(sum[:]) }

// newBlocklist mở tệp chặn khẩn trong một state_dir mới, chưa có tệp.
func newBlocklist(t *testing.T) (*Blocklist, string) {
	t.Helper()
	path := BlocklistPath(t.TempDir())
	return OpenBlocklist(path, slog.New(slog.NewTextHandler(t.Output(), nil))), path
}

// writeFile ghi đè nội dung tệp chặn, như một người sửa tay.
func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// wantBlocked kiểm trạng thái chặn của token A và token B sau khi đọc lại tệp.
func wantBlocked(t *testing.T, b *Blocklist, a, bb bool) {
	t.Helper()
	b.reload(t.Context())
	if got, gotB := b.Blocked(KindToken, sumA), b.Blocked(KindToken, sumB); got != a || gotB != bb {
		t.Errorf("chặn A = %v, B = %v; muốn %v, %v", got, gotB, a, bb)
	}
}

// Chặn rồi bỏ chặn: theo đúng loại danh tính, nhận mã 12 tới 64 ký tự hex hoa hay thường, chặn lần
// hai không thêm dòng, và bỏ chặn thứ không chặn là lỗi.
func TestBlocklist_BlockUnblock_T31(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		id   string // mã đưa cho Block
		undo string // mã đưa cho Unblock
	}{
		{name: "mã ngắn", id: ShortID(sumA), undo: ShortID(sumA)},
		{name: "chữ hoa", id: strings.ToUpper(ShortID(sumA)), undo: ShortID(sumA)},
		{name: "chặn mã đầy đủ, bỏ bằng mã ngắn", id: full(sumA), undo: ShortID(sumA)},
		{name: "chặn mã ngắn, bỏ bằng mã đầy đủ", id: ShortID(sumA), undo: full(sumA)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b, path := newBlocklist(t)
			wantBlocked(t, b, false, false)

			res, err := Block(path, KindToken, tt.id)
			if err != nil || !res.Added {
				t.Fatalf("Block = %+v, %v; muốn thêm được", res, err)
			}
			wantBlocked(t, b, true, false)
			if b.Blocked(KindCert, sumA) {
				t.Error("chặn token mà chứng chỉ cùng mã cũng bị chặn")
			}
			if res, err := Block(path, KindToken, tt.id); err != nil || res.Added {
				t.Errorf("Block lần hai = %+v, %v; muốn không thêm, không lỗi", res, err)
			}

			if err := Unblock(path, KindToken, tt.undo); err != nil {
				t.Fatalf("Unblock = %v", err)
			}
			wantBlocked(t, b, false, false)
			if err := Unblock(path, KindToken, tt.undo); !errors.Is(err, ErrNotBlocked) {
				t.Errorf("Unblock lần hai = %v, muốn ErrNotBlocked", err)
			}
		})
	}
}

// Mã sai dạng và state_dir không tồn tại (gõ nhầm đường dẫn) là lỗi, và không tạo gì: báo "đã chặn"
// vào một chỗ không tiến trình nào đọc là tệ nhất.
func TestBlocklist_Rejected_T31(t *testing.T) {
	t.Parallel()
	_, path := newBlocklist(t)
	for _, id := range []string{"", "9f2c", "9f2c31ab04dX", strings.Repeat("a", 65)} {
		if _, err := Block(path, KindToken, id); !errors.Is(err, ErrBadID) {
			t.Errorf("Block(%q) = %v, muốn ErrBadID", id, err)
		}
		if err := Unblock(path, KindToken, id); !errors.Is(err, ErrBadID) {
			t.Errorf("Unblock(%q) = %v, muốn ErrBadID", id, err)
		}
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("mã sai mà vẫn tạo tệp: %v", err)
	}

	missing := BlocklistPath(filepath.Join(t.TempDir(), "go-nham"))
	if _, err := Block(missing, KindToken, ShortID(sumA)); err == nil || !strings.Contains(err.Error(), "go-nham") {
		t.Errorf("Block vào state_dir không có = %v, muốn lỗi nêu thư mục", err)
	}
	if _, err := os.Stat(filepath.Dir(missing)); !os.IsNotExist(err) {
		t.Errorf("Block tự tạo state_dir: %v", err)
	}
}

// Tệp chặn hỏng hay đọc không được không bao giờ tự bỏ chặn: mọi mã đang chặn giữ nguyên, dòng đọc
// được vẫn được thêm. Chỉ một tệp đọc trọn và đúng, hay không còn tệp, mới bỏ được.
func TestBlocklist_BadFileKeepsBlocks_T31(t *testing.T) {
	t.Parallel()
	b, path := newBlocklist(t)
	lineA, lineB := "token "+ShortID(sumA)+"\n", "token "+ShortID(sumB)+"\n"
	writeFile(t, path, lineA)
	wantBlocked(t, b, true, false)

	writeFile(t, path, "rác\n")
	wantBlocked(t, b, true, false)
	writeFile(t, path, "token 9f2c\n"+lineB) // dòng đầu bị cắt cụt, dòng sau đọc được
	wantBlocked(t, b, true, true)
	writeFile(t, path, "") // tệp rỗng: bị cắt, không phải "không chặn ai"
	wantBlocked(t, b, true, true)

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil { // đọc một thư mục thì hỏng
		t.Fatal(err)
	}
	wantBlocked(t, b, true, true)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	wantBlocked(t, b, false, false) // không còn tệp: không chặn ai

	writeFile(t, path, lineA+lineB)
	wantBlocked(t, b, true, true)
	writeFile(t, path, "# chỉ còn B\n\n"+lineB)
	wantBlocked(t, b, false, true)
}

// Lệnh trên tệp đang hỏng: chặn vẫn làm (lệnh khẩn), giữ nguyên dòng hỏng và nói số dòng; bỏ chặn thì
// từ chối, vì ghi lại tệp lúc này có thể làm mất dòng chặn.
func TestBlocklist_EditDamaged_T31(t *testing.T) {
	t.Parallel()
	_, path := newBlocklist(t)
	writeFile(t, path, "token "+ShortID(sumA)+"\nrác") // không xuống dòng ở cuối
	res, err := Block(path, KindToken, ShortID(sumB))
	if err != nil || !res.Added || res.BadLine != 2 {
		t.Fatalf("Block trên tệp hỏng = %+v, %v; muốn thêm được, dòng hỏng 2", res, err)
	}
	data, err := os.ReadFile(path) //nolint:gosec // G304: tệp trong thư mục tạm của bài
	if err != nil {
		t.Fatal(err)
	}
	want := "token " + ShortID(sumA) + "\nrác\ntoken " + ShortID(sumB) + "\n"
	if string(data) != want {
		t.Errorf("tệp = %q, muốn %q", data, want)
	}
	if err := Unblock(path, KindToken, ShortID(sumA)); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Errorf("Unblock trên tệp hỏng = %v, muốn lỗi nêu dòng 2", err)
	}
}

// Hai mươi lệnh chặn cùng lúc không lệnh nào làm mất dòng của lệnh kia.
func TestBlocklist_ConcurrentBlocks_T31(t *testing.T) {
	t.Parallel()
	b, path := newBlocklist(t)
	sums := make([][32]byte, 20)
	var wg sync.WaitGroup
	for i := range sums {
		sums[i] = Sum([]byte{byte(i)})
		wg.Go(func() {
			if _, err := Block(path, KindCert, ShortID(sums[i])); err != nil {
				t.Errorf("Block: %v", err)
			}
		})
	}
	wg.Wait()
	b.reload(t.Context())
	for i, sum := range sums {
		if !b.Blocked(KindCert, sum) {
			t.Errorf("mã thứ %d bị mất", i)
		}
	}
}

// Run đọc lại mỗi 5 giây: tệp ghi sau lần đọc đầu có hiệu lực ở nhịp kế tiếp.
func TestBlocklist_RereadsEvery5s_T31(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b, path := newBlocklist(t)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			b.Run(ctx)
		}()
		defer func() { cancel(); <-done }()

		writeFile(t, path, "token "+ShortID(sumA)+"\n")
		time.Sleep(4 * time.Second)
		synctest.Wait()
		if b.Blocked(KindToken, sumA) {
			t.Error("chặn trước nhịp đọc lại")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if !b.Blocked(KindToken, sumA) {
			t.Error("sau 5 giây vẫn chưa chặn")
		}
	})
}

// Tệp người vận hành viết tay, không có dòng chú thích đầu: bỏ chặn dòng cuối cùng vẫn phải có hiệu
// lực, không được để lại tệp rỗng bị coi là hỏng.
func TestBlocklist_UnblockLastHandWritten_T31(t *testing.T) {
	t.Parallel()
	b, path := newBlocklist(t)
	writeFile(t, path, "token "+ShortID(sumA)+"\n")
	wantBlocked(t, b, true, false)
	if err := Unblock(path, KindToken, ShortID(sumA)); err != nil {
		t.Fatal(err)
	}
	wantBlocked(t, b, false, false)
}

// Blocked chạy ở mỗi bản ghi syslog nên không được cấp phát, kể cả khi tệp chặn có mã.
func TestBlocklist_BlockedDoesNotAllocate(t *testing.T) {
	b, path := newBlocklist(t)
	writeFile(t, path, "cert "+full(sumA)+"\n")
	b.reload(t.Context())
	for name, sum := range map[string][32]byte{"trúng": sumA, "trượt": sumB} {
		if n := testing.AllocsPerRun(100, func() { b.Blocked(KindCert, sum) }); n != 0 {
			t.Errorf("Blocked (%s) cấp phát %v lần mỗi lời gọi, muốn 0", name, n)
		}
	}
}
