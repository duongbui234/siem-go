//go:build integration

package archive_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/duongbui234/siem-go/internal/archive"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/offsets"
)

// Bài của "làm lại không thiếu, không chồng" (LLD 05 mục 3.11, ticket 17).

// errDead là lỗi mà một bước trả khi bài giết tiến trình ở đó.
var errDead = errors.New("killed by the test")

// dyingDB là DB của vòng việc nền mà giao dịch ghi nhận tệp chết trước hoặc sau COMMIT.
type dyingDB struct {
	lease.DB
	after bool
	armed bool
}

// Begin cài lease.DB.
func (d *dyingDB) Begin(ctx context.Context) (pgx.Tx, error) {
	tx, err := d.DB.Begin(ctx)
	return &dyingTx{Tx: tx, db: d}, err
}

// dyingTx là một giao dịch của dyingDB; insert bật lên khi nó đã chạm bảng archive_files.
type dyingTx struct {
	pgx.Tx
	db     *dyingDB
	insert bool
}

// Exec nhớ giao dịch này có ghi nhận tệp hay không.
func (t *dyingTx) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	t.insert = t.insert || strings.Contains(sql, "archive_files")
	return t.Tx.Exec(ctx, sql, args...)
}

// Commit chết trước hoặc sau khi PostgreSQL đã nhận.
func (t *dyingTx) Commit(ctx context.Context) error {
	if !t.insert || !t.db.armed {
		return t.Tx.Commit(ctx)
	}
	if t.db.after {
		if err := t.Tx.Commit(ctx); err != nil {
			return err
		}
	}
	return errDead
}

// whole đòi bản lưu của topic, partition phủ đúng want mà không hở, không chồng; tệp nào đã ghi nhận cũng tải về được,
// khớp băm, và có đúng một bản kê một phiên bản; không bản kê nào trên kho mà PostgreSQL không biết. Trả số phiên bản mồ côi:
// tệp nằm trên kho mà không bản kê nào trỏ tới.
func (b *bench) whole(t *testing.T, partition int32, want offsets.Range) (orphans int) {
	t.Helper()
	at := want.From
	known := map[string]string{} // tên → phiên bản
	for _, f := range b.files(t) {
		known[f.Key] = f.Version
		if f.Partition != partition {
			continue
		}
		if f.From != at {
			t.Errorf("tệp %s bắt đầu ở %d, muốn nối tiếp ở %d", f.Key, f.From, at)
		}
		at = f.To
		if got := archive.DigestOf(b.download(t, f.Key, f.Version)); !bytes.Equal(got[:], f.Stored) {
			t.Errorf("%s: tải về khác băm đã ghi", f.Key)
		}
		if m := b.manifest(t, f.Key); m.VersionID != f.Version || m.Range != f.Range {
			t.Errorf("bản kê của %s trỏ tới %s %s", f.Key, m.VersionID, m.Range)
		}
	}
	if at != want.To {
		t.Errorf("bản lưu tới %d, muốn %d", at, want.To)
	}
	manifests := map[string]int{}
	for _, v := range b.versions(t) {
		if strings.HasSuffix(v.Key, ".json") {
			manifests[v.Key]++
		} else if known[v.Key] != v.ID {
			orphans++
		}
	}
	for key := range known {
		if n := manifests[archive.ManifestKey(key)]; n != 1 {
			t.Errorf("bản kê của %s có %d phiên bản, muốn 1", key, n)
		}
		delete(manifests, archive.ManifestKey(key))
	}
	if len(manifests) != 0 {
		t.Errorf("bản kê mà PostgreSQL không biết: %v", manifests)
	}
	return orphans
}

// litter để lại một tệp tạm như tiến trình bị kill -9 giữa lúc ghi.
func (b *bench) litter(t *testing.T) {
	t.Helper()
	dir := filepath.Join(b.state, "archive")
	if err := errors.Join(os.MkdirAll(dir, 0o700), os.WriteFile(filepath.Join(dir, "export-123.parquet.age"), []byte("dở"), 0o600)); err != nil {
		t.Fatal(err)
	}
}

// TestArchive_KillEveryStep_INV12: jobs chết ở từng bước của việc xuất, trước hoặc sau khi hệ ngoài đã nhận, rồi khởi động
// lại. Lượt sau nối tiếp: các dải không hở, không chồng, mỗi tệp một bản kê. Chỉ cú chết giữa "tệp đã gửi" và "bản kê đã
// gửi" để lại một phiên bản mồ côi.
func TestArchive_KillEveryStep_INV12(t *testing.T) {
	t.Parallel()
	// onStore giết ở một lời gọi tới kho đối tượng.
	onStore := func(after bool, op, suffix string) func(*bench) {
		return func(b *bench) {
			die := func(gotOp, key string) error {
				if gotOp == op && strings.HasSuffix(key, suffix) {
					return errDead
				}
				return nil
			}
			if after {
				b.store.after = die
			} else {
				b.store.before = die
			}
		}
	}
	onReplica := func(op string) func(*bench) {
		return func(b *bench) {
			b.replica.before = func(got string) error {
				if got == op {
					return errDead
				}
				return nil
			}
		}
	}
	for _, tt := range []struct {
		name    string
		kill    func(*bench)
		orphans int
		adopted int  // tệp đã nằm trọn trên kho trước khi chết
		alive   bool // chỉ lượt đó hỏng, sau một lượt tốt; tiến trình vẫn sống và tự làm lại
	}{
		{"1. trước khi chọn dải", onStore(false, "check", ""), 0, 0, false},
		{"2. hỏi tóm tắt", onReplica("summarize"), 0, 0, false},
		{"3. đếm phần phải có", onReplica("count"), 0, 0, false},
		{"4. giữa lúc lấy Parquet", func(b *bench) {
			b.replica.around = func(ctx context.Context, w io.Writer, next func(context.Context, io.Writer) (int64, error)) (int64, error) {
				return next(ctx, &tripwire{w: w, left: 1000, trip: func() error { return errDead }})
			}
		}, 0, 0, false},
		{"5. lấy xong, chưa so số dòng", func(b *bench) {
			b.replica.around = func(ctx context.Context, w io.Writer, next func(context.Context, io.Writer) (int64, error)) (int64, error) {
				_, err := next(ctx, w)
				return 0, errors.Join(err, errDead)
			}
		}, 0, 0, false},
		{"6. trước khi gửi tệp", onStore(false, "put", ".age"), 0, 0, false},
		{"6. kho đã nhận tệp", onStore(true, "put", ".age"), 1, 0, false},
		{"7. trước khi tải về băm lại", onStore(false, "get", ".age"), 1, 0, false},
		{"8. trước khi gửi bản kê", onStore(false, "put", ".json"), 1, 0, false},
		{"8. kho đã nhận bản kê", onStore(true, "put", ".json"), 0, 1, false},
		{"9. trước COMMIT", func(b *bench) { b.runnerDB = &dyingDB{DB: b.app, armed: true} }, 0, 1, false},
		{"9. trước COMMIT, tiến trình còn sống", func(b *bench) { b.runnerDB = &dyingDB{DB: b.app, armed: true} }, 0, 1, true},
		{"9. sau COMMIT", func(b *bench) { b.runnerDB = &dyingDB{DB: b.app, armed: true, after: true} }, 0, 0, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b := newBench(t)
			b.arc.SetMaxRows(400)
			b.fill(t, topicID, 2, span(50, 1000))
			if tt.alive {
				b.verified(t, topicID, 2, 50, 60, time.Now())
				b.report(t)
			}
			b.verified(t, topicID, 2, 50, 1000, time.Now())
			tt.kill(b)
			if _, err := b.pass(t); err == nil {
				t.Fatal("lượt bị giết mà vẫn tốt: bài không giết đúng chỗ")
			}
			b.litter(t)

			// Tiến trình mới: mọi hệ ngoài lành lại. Giữa chừng có thêm log.
			b.store.before, b.store.after, b.replica.before, b.replica.around, b.runnerDB = nil, nil, nil, nil, nil
			if !tt.alive {
				b.restart(t)
			}
			b.arc.SetMaxRows(500) // khác lượt trước: tệp nhận lại giữ dải cũ, không theo cỡ mới
			b.fill(t, topicID, 2, span(1000, 1200))
			b.verified(t, topicID, 2, 50, 1200, time.Now())
			rep, _ := b.report(t)
			if rep.Adopted != tt.adopted {
				t.Errorf("nhận lại %d tệp, muốn %d", rep.Adopted, tt.adopted)
			}
			if n := b.whole(t, 2, offsets.Range{From: 50, To: 1200}); n != tt.orphans {
				t.Errorf("%d phiên bản mồ côi, muốn %d", n, tt.orphans)
			}
			if left, _ := os.ReadDir(filepath.Join(b.state, "archive")); len(left) != 0 {
				t.Errorf("còn sót %d tệp tạm", len(left))
			}
		})
	}
}

// TestArchive_PostgresRestoredToYesterday: PostgreSQL quay về lúc trước ba tệp gần nhất. Lượt sau nhận lại đúng ba bản kê đó
// và không ghi thêm gì lên kho đối tượng, dù tiến trình có khởi động lại hay không, và dù mốc đối soát cũng lùi theo.
func TestArchive_PostgresRestoredToYesterday(t *testing.T) {
	t.Parallel()
	for _, restarted := range []bool{true, false} {
		t.Run(fmt.Sprintf("khởi động lại %v", restarted), func(t *testing.T) {
			t.Parallel()
			b := newBench(t)
			b.arc.SetMaxRows(100)
			b.fill(t, topicID, 0, span(0, 500))
			b.verified(t, topicID, 0, 0, 500, time.Now())
			if rep, _ := b.report(t); rep.Files != 5 {
				t.Fatalf("%d tệp, muốn 5", rep.Files)
			}
			before := b.versions(t)

			// yesterday đưa PostgreSQL về lúc chỉ có hai tệp đầu. Số thế hệ của việc cũng nằm trong đó nên cũng lùi.
			yesterday := func() {
				b.exec(t, "DELETE FROM siem.archive_files WHERE from_offset >= 200")
				b.exec(t, "UPDATE siem.job_state SET lease_epoch = lease_epoch - 1")
			}
			yesterday()
			b.verified(t, topicID, 0, 0, 250, time.Now()) // đối soát cũng chỉ nhớ tới đây
			if restarted {
				b.restart(t)
				b.arc.SetMaxRows(100)
			}
			if rep, _ := b.report(t); rep.Adopted != 1 || rep.Files != 0 {
				t.Errorf("mốc đối soát ở 250: %+v, muốn nhận lại đúng một tệp [200, 300)", rep)
			}
			b.verified(t, topicID, 0, 0, 500, time.Now())
			if restarted {
				b.restart(t)
				b.arc.SetMaxRows(100)
			} else {
				yesterday()
			}
			rep, _ := b.report(t)
			if want := map[bool]int{true: 2, false: 3}[restarted]; rep.Adopted != want || rep.Files != 0 {
				t.Errorf("%+v, muốn nhận lại %d tệp và không xuất tệp nào", rep, want)
			}
			b.whole(t, 0, offsets.Range{From: 0, To: 500})
			if after := b.versions(t); len(after) != len(before) {
				t.Errorf("bucket có %d phiên bản, trước đó %d: đã ghi thêm", len(after), len(before))
			}
		})
	}
}

// TestArchive_TopicRecreatedSameDay: topic bị xoá rồi tạo lại trong ngày thì offset đếm lại từ 0. Hai topic, cùng partition,
// cùng dải, là hai tệp với hai tên, và nội dung của mỗi tệp là của đúng topic đó.
func TestArchive_TopicRecreatedSameDay(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	again := uuid.MustParse("f00dfeed-4a2f-4c11-9e55-730d128abb01")
	for _, id := range []uuid.UUID{topicID, again} {
		b.fill(t, id, 0, span(0, 20))
		b.verified(t, id, 0, 0, 20, time.Now())
	}
	b.report(t)
	var keys []string
	for _, f := range b.files(t) {
		keys = append(keys, f.Key)
		if m := b.manifest(t, f.Key); !strings.Contains(f.Key, m.TopicID.String()[:8]) {
			t.Errorf("tệp %s mang bản kê của topic %s", f.Key, m.TopicID)
		}
	}
	slices.Sort(keys)
	if want := []string{"events/dt=2026-12-23/p=0/0b9d6c1e-0-20.parquet.age", "events/dt=2026-12-23/p=0/f00dfeed-0-20.parquet.age"}; !slices.Equal(keys, want) {
		t.Errorf("các tệp %q, muốn %q", keys, want)
	}
}

// TestArchive_StoreDownThenUp: kho đối tượng chết qua vài lượt thì các dải dồn lại. Nó sống lại thì phần dồn được xuất theo
// đúng thứ tự offset, và không lượt lỗi nào để lại dòng nào trong PostgreSQL.
func TestArchive_StoreDownThenUp(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	b.arc.SetMaxRows(100)
	b.store.before = func(string, string) error { return errDead }
	for end := int64(100); end <= 300; end += 100 {
		b.fill(t, topicID, 0, span(end-100, end))
		b.verified(t, topicID, 0, 0, end, time.Now())
		if _, err := b.pass(t); !errors.Is(err, errDead) {
			t.Fatalf("lượt lúc kho chết: %v", err)
		}
	}
	if n := len(b.files(t)); n != 0 {
		t.Fatalf("lúc kho chết mà có %d tệp được ghi nhận", n)
	}
	b.store.before = nil
	if rep, _ := b.report(t); rep.Files != 3 {
		t.Errorf("sống lại: %+v, muốn 3 tệp", rep)
	}
	b.whole(t, 0, offsets.Range{From: 0, To: 300})
	var inOrder bool
	if err := b.admin.QueryRow(t.Context(), `SELECT bool_and(ok) FROM (SELECT uploaded_at >= lag(uploaded_at, 1, uploaded_at) OVER (ORDER BY from_offset) AS ok
FROM siem.archive_files) q`).Scan(&inOrder); err != nil || !inOrder {
		t.Errorf("các dải không được xuất theo thứ tự offset (%v)", err)
	}
}

// TestArchive_ForeignManifestIgnored: ai có khoá ghi bucket thì đặt được một bản kê giả vào đúng chỗ của dải kế tiếp. Nhận nó
// là bỏ qua dải thật mà không ai biết. Mỗi ca sửa một chỗ của bản kê thật; tất cả phải bị bỏ qua, có log, và dải được xuất lại.
func TestArchive_ForeignManifestIgnored(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		edit func(string) string
		why  string
	}{
		{"không phải JSON", func(string) string { return "???" }, "not a readable manifest"},
		{"của bản cài khác", func(s string) string {
			return strings.Replace(s, testInstall, "00000000-0000-4000-8000-000000000001", 1)
		}, "another installation"},
		{"khai nhiều dòng hơn", func(s string) string { return strings.Replace(s, `"rows": 40`, `"rows": 41`, 1) }, "it counts 41 rows, the store has 40"},
		{"tên nói một dải, nội dung nói dải khác", func(s string) string { return strings.Replace(s, `"to": 40`, `"to": 39`, 1) }, "does not match its name"},
		{"băm khác", func(s string) string { return strings.Replace(s, `"sha256_stored": "`, `"sha256_stored": "00`, 1) }, "not a readable manifest"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b := newBench(t)
			b.fill(t, topicID, 0, span(0, 40))
			b.verified(t, topicID, 0, 0, 40, time.Now())
			b.report(t)
			key := b.files(t)[0].Key
			genuine := string(b.download(t, archive.ManifestKey(key), ""))
			fake := tt.edit(genuine)
			if fake == genuine {
				t.Fatal("bài không sửa được bản kê")
			}
			b.replaceBucket(t)
			if _, err := b.store.Put(t.Context(), archive.ManifestKey(key), strings.NewReader(fake), int64(len(fake))); err != nil {
				t.Fatal(err)
			}
			b.exec(t, "DELETE FROM siem.archive_files")
			b.restart(t)
			if rep, _ := b.report(t); rep.Adopted != 0 || rep.Files != 1 || rep.Rows != 40 {
				t.Errorf("%+v, muốn xuất lại dải đó", rep)
			}
			if !strings.Contains(b.log.String(), tt.why) {
				t.Errorf("log không nói %q:\n%s", tt.why, b.log.String())
			}
		})
	}
}
