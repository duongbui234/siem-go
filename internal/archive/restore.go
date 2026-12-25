package archive

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"filippo.io/age"
	"golang.org/x/sync/errgroup"

	"github.com/duongbui234/siem-go/internal/platform/s3x"
)

// Tệp này là chiều ngược của việc xuất: từ kho đối tượng về lại Parquet. Chỉ siemctl trên máy chủ dùng, vì nó cần khoá đọc.

// ErrWrongKey là lỗi khi khoá đọc không phải khoá của tệp.
var ErrWrongKey = errors.New("the archive file was not encrypted for this key")

// Open tải đúng phiên bản của f, giải mã, chép Parquet vào w, và đòi cả hai băm của bản kê khớp. Dữ liệu chảy thẳng:
//
//	kho đối tượng → băm bản mã → age → băm Parquet → w
//
// Khoá sai là ErrWrongKey, và khi đó w chưa nhận byte nào. Nội dung hỏng hay phiên bản không còn là ErrDamaged; khi đó w có thể đã
// nhận một phần, nên người gọi chỉ được dùng thứ trong w sau khi hàm này về mà không lỗi.
func Open(ctx context.Context, store Store, f File, key age.Identity, w io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, transferTime(f.Bytes))
	defer cancel()
	body, err := store.Get(ctx, f.Key, f.VersionID)
	if gone(err) {
		return fmt.Errorf("%s: the recorded version is gone: %w", f.Key, ErrDamaged)
	}
	if err != nil {
		return err
	}
	defer func() { _ = body.Close() }()

	stored, plain := sha256.New(), sha256.New()
	sealed := io.TeeReader(body, stored) // đọc tới đâu băm tới đó
	parquet, err := age.Decrypt(sealed, key)
	if err != nil {
		if _, wrong := errors.AsType[*age.NoIdentityMatchError](err); wrong {
			return fmt.Errorf("%s: %w", f.Key, ErrWrongKey)
		}
		return fmt.Errorf("%s: %w: %w", f.Key, ErrDamaged, err)
	}
	if _, err := io.Copy(io.MultiWriter(w, plain), parquet); err != nil {
		// age dừng ở khối sai đầu tiên, trước khi băm nói được gì. Đọc nốt để biết là tệp hỏng, hay chỉ là mạng đứt hay w không nhận nữa.
		if _, rest := io.Copy(io.Discard, sealed); rest == nil && Digest(stored.Sum(nil)) != f.SHA256Stored {
			return fmt.Errorf("%s: %w: %w", f.Key, ErrDamaged, err)
		}
		return fmt.Errorf("%s: decrypt: %w", f.Key, err)
	}
	// age đã đọc hết phần của nó; còn byte nào phía sau thì tệp dài hơn thứ ta đã gửi, và băm phải thấy cả phần đó.
	if _, err := io.Copy(io.Discard, sealed); err != nil {
		return fmt.Errorf("%s: %w", f.Key, err)
	}
	if got := Digest(stored.Sum(nil)); got != f.SHA256Stored {
		return fmt.Errorf("%s: %w: stored hash is %s, the manifest says %s", f.Key, ErrDamaged, got, f.SHA256Stored)
	}
	if got := Digest(plain.Sum(nil)); got != f.SHA256Plain {
		return fmt.Errorf("%s: %w: content hash is %s, the manifest says %s", f.Key, ErrDamaged, got, f.SHA256Plain)
	}
	return nil
}

// latestWithin là số ngày Latest nhìn lùi. Bằng hạn khoá của bucket: xa hơn thì không còn tệp nào.
const latestWithin = 365

// Latest tìm tệp mới nhất của bản lưu: ngày gần nhất có tệp, và trong ngày đó là bản kê được ghi sau cùng. ok = false khi bản lưu
// trống. Nó hỏi từng ngày một, từ ngày mai lùi về, nên với một bản lưu đang chạy thì chỉ vài lần hỏi.
func Latest(ctx context.Context, store Store, now time.Time) (f File, ok bool, err error) {
	s := newShelf(store)
	for back := -1; back <= latestWithin; back++ {
		names, err := s.day(ctx, now.UTC().AddDate(0, 0, -back).Format(time.DateOnly))
		if err != nil {
			return File{}, false, err
		}
		var newest s3x.Version
		for _, v := range names {
			// Nhiều kho chỉ giữ giờ tới giây; cùng giây thì lấy theo tên, để hai lần gọi ra một kết quả.
			if c := v.Modified.Compare(newest.Modified); c > 0 || c == 0 && v.Key > newest.Key {
				newest = v
			}
		}
		if newest.Key != "" {
			f, err := s.file(ctx, newest)
			return f, err == nil, err
		}
	}
	return File{}, false, nil
}

// Day đọc mọi bản kê của một ngày UTC, mỗi tên lấy phiên bản đầu tiên, vài bản cùng lúc: một ngày có khoảng 600 tên, và mỗi lần hỏi một
// kho thuê mất khoảng 100 ms. Kết quả xếp theo topic, partition rồi offset. Không bản kê nào bị bỏ qua: đọc không được là lỗi.
func Day(ctx context.Context, store Store, day time.Time) ([]File, error) {
	s := newShelf(store)
	names, err := s.day(ctx, day.UTC().Format(time.DateOnly))
	if err != nil {
		return nil, err
	}
	var (
		mu  sync.Mutex // bảo vệ out
		out = make([]File, 0, len(names))
	)
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(readAtOnce)
	for _, v := range names {
		g.Go(func() error {
			f, err := s.file(ctx, v)
			if err != nil {
				return err
			}
			mu.Lock()
			defer mu.Unlock()
			out = append(out, f)
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	slices.SortFunc(out, func(a, b File) int {
		return cmp.Or(bytes.Compare(a.TopicID[:], b.TopicID[:]), cmp.Compare(a.Partition, b.Partition), cmp.Compare(a.From, b.From))
	})
	return out, nil
}

// readAtOnce là số bản kê đọc cùng lúc.
const readAtOnce = 8

// DayOf đọc ngày trong tên một tệp của bản lưu; zero khi tên không đúng dạng.
func DayOf(key string) time.Time { return dayOf(key) }

// file đọc đúng phiên bản v của một bản kê. Không đọc được là ErrDamaged: khôi phục mà lặng lẽ bỏ qua nó thì mất một dải mà không
// ai biết.
func (s *shelf) file(ctx context.Context, v s3x.Version) (File, error) {
	m, err := readManifest(ctx, s.store, v.Key, v.ID)
	if err != nil {
		return File{}, err
	}
	if m == nil || m.Version != manifestVersion {
		return File{}, fmt.Errorf("%s: %w: unreadable manifest", v.Key, ErrDamaged)
	}
	return File{Key: fileOf(v.Key), Manifest: *m}, nil
}

// ParseIdentity đọc một khoá đọc AGE-SECRET-KEY-…, cả hai loại. Lỗi không chép lại khoá.
func ParseIdentity(s string) (age.Identity, error) {
	ids, err := age.ParseIdentities(strings.NewReader(s)) //nolint:staticcheck // SA1019: nhận cả X25519, như khoá công khai ở New
	if err != nil || len(ids) != 1 {
		return nil, errors.New("not a valid age secret key (AGE-SECRET-KEY-…)")
	}
	return ids[0], nil
}

// NewKey sinh một cặp khoá cho bản lưu của một bản cài mới: khoá đọc, và khoá công khai cho archive.recipient. Mặc định là loại hậu
// lượng tử; classic là X25519, có khoá công khai ngắn hơn nhiều.
func NewKey(classic bool) (identity, recipient string, err error) {
	if classic {
		id, err := age.GenerateX25519Identity() //nolint:staticcheck // SA1019: người vận hành đã đòi loại này
		if err != nil {
			return "", "", fmt.Errorf("generate archive key: %w", err)
		}
		return id.String(), id.Recipient().String(), nil
	}
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		return "", "", fmt.Errorf("generate archive key: %w", err)
	}
	return id.String(), id.Recipient().String(), nil
}
