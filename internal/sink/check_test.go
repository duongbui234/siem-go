package sink

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
)

// checker dựng một Service chỉ đủ cho checkStore: nơi ghi sự cố và mã bản cài.
func checker() *Service {
	return &Service{
		deps: newDependencies(slog.New(slog.DiscardHandler)),
		cfg:  Config{Gate: install.NewGate(uuid.MustParse("6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10"), nil, nil)},
	}
}

// Kho chưa trả lời thì hỏi lại sau 1, 2, 4, 8, 16 giây rồi đều 30 giây, không bao giờ thoát; tắt
// đúng lúc đang chờ thì trả nil ngay, không đợi hết nhịp. Đồng hồ là đồng hồ giả của synctest.
func TestCheckStore_BacksOffAndStops(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		start := time.Now()
		var asked []time.Duration
		done := make(chan error, 1)
		go func() {
			done <- checker().checkStore(ctx, func(context.Context, string) (chquery.StoreInfo, error) {
				asked = append(asked, time.Since(start))
				return chquery.StoreInfo{}, syscall.ECONNREFUSED
			})
		}()

		time.Sleep(100 * time.Second)
		synctest.Wait()
		s := time.Second
		if want := []time.Duration{0, s, 3 * s, 7 * s, 15 * s, 31 * s, 61 * s, 91 * s}; !slices.Equal(asked, want) {
			t.Errorf("hỏi kho lúc %v, muốn %v", asked, want)
		}

		stopping := time.Now()
		cancel()
		if err := <-done; err != nil {
			t.Errorf("checkStore = %v khi tắt, muốn nil", err)
		}
		if waited := time.Since(stopping); waited != 0 {
			t.Errorf("tắt phải chờ %v, muốn trả ngay", waited)
		}
	})
}

// Lỗi không tạm thời (câu hỏi sai, lược đồ lạ) thì hỏi một lần rồi thoát: chờ không sửa được nó. Sai
// mật khẩu không thuộc loại này: chquery xếp nó là tạm thời.
func TestCheckStore_PermanentErrorExits(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		denied := errors.New("unknown column")
		calls := 0
		err := checker().checkStore(t.Context(), func(context.Context, string) (chquery.StoreInfo, error) {
			calls++
			return chquery.StoreInfo{}, denied
		})
		if !errors.Is(err, denied) || calls != 1 {
			t.Errorf("checkStore = %v sau %d lần hỏi, muốn lỗi của kho sau 1 lần", err, calls)
		}
	})
}

// Mỗi điều kiện từ chối kho một ca; lỗi phải nêu thứ đang có và thứ cần.
func TestVerifyStore(t *testing.T) {
	t.Parallel()
	own := uuid.MustParse("6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10")
	other := uuid.MustParse("0b9d6c1e-52a4-4f0f-8a37-c1d2e3f40516")
	const good = "ReplicatedMergeTree('/clickhouse/tables/{shard}/siem/events', '{replica}') ORDER BY time " +
		"SETTINGS storage_policy = 'siem_hot', fsync_after_insert = 1, fsync_part_directory = 1, min_rows_to_fsync_after_merge = 1"
	tests := []struct {
		name string
		info chquery.StoreInfo
		want []string // rỗng: chấp nhận
	}{
		{name: "đúng", info: chquery.StoreInfo{Engine: good, Installs: []uuid.UUID{own}}},
		{name: "không có bảng", info: chquery.StoreInfo{}, want: []string{"no table events"}},
		{name: "chưa có mã", info: chquery.StoreInfo{Engine: good}, want: []string{"no install id", own.String()}},
		{name: "mã của bản cài khác", info: chquery.StoreInfo{Engine: good, Installs: []uuid.UUID{other}}, want: []string{other.String(), own.String()}},
		{name: "hai mã", info: chquery.StoreInfo{Engine: good, Installs: []uuid.UUID{own, other}}, want: []string{other.String()}},
		{
			name: "không nhân bản",
			info: chquery.StoreInfo{Engine: strings.Replace(good, "ReplicatedMergeTree", "MergeTree", 1), Installs: []uuid.UUID{own}},
			want: []string{"a Replicated engine", "it has: MergeTree"},
		},
		{
			name: "fsync tắt",
			info: chquery.StoreInfo{Engine: strings.Replace(good, "fsync_after_insert = 1", "fsync_after_insert = 0", 1), Installs: []uuid.UUID{own}},
			want: []string{"lacks fsync_after_insert = 1,"},
		},
		{
			name: "không đặt fsync nào",
			info: chquery.StoreInfo{Engine: "ReplicatedMergeTree ORDER BY time", Installs: []uuid.UUID{own}},
			want: []string{"fsync_after_insert = 1, fsync_part_directory = 1, min_rows_to_fsync_after_merge = 1"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := verifyStore(tt.info, "siem", own)
			if len(tt.want) == 0 {
				if err != nil {
					t.Fatalf("verifyStore = %v, muốn nil", err)
				}
				return
			}
			if err == nil {
				t.Fatal("verifyStore = nil, muốn lỗi")
			}
			for _, w := range tt.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("lỗi %q không nêu %q", err, w)
				}
			}
		})
	}
}
