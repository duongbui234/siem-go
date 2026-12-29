//go:build integration

package audit_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: audit.Exporter.Step và audit.Compare, trên PostgreSQL thật, bằng đúng role siem_app (LLD 10 mục 3.13). Bên nhận
// là một slice; vòng việc nền, Kafka và ClickHouse thật được thử ở gói e2e.

// week là hạn giữ log của các bài này.
const week = 7 * 24 * time.Hour

// exportBench là một PostgreSQL đã cài, cùng một bản sao trong bộ nhớ.
type exportBench struct {
	root, api, app *pgxpool.Pool
	copies         [][]byte // mọi lần chép, kể cả chép lại; như kho, không tự bỏ trùng
	batches        []int    // số dòng mỗi lần chép
	fail           error    // khác nil: bên nhận không nhận
	after          func()   // gọi sau khi bên nhận đã giữ các dòng, trước khi Write trả về
	told           []string // lời khai khôi phục đã kể
}

// newExportBench dựng PostgreSQL riêng cho bài.
func newExportBench(t *testing.T) *exportBench {
	t.Helper()
	admin := testkit.MigratedPostgres(t)
	return &exportBench{
		root: openPool(t, admin), api: openPool(t, roleDSN(t, admin, "siem_api")), app: openPool(t, roleDSN(t, admin, "siem_app")),
	}
}

// add ghi n dòng kiểm toán mang đối tượng object.
func (b *exportBench) add(t *testing.T, object string, n int) {
	t.Helper()
	for range n {
		if err := appendRow(t.Context(), b.api, entry(object)); err != nil {
			t.Fatalf("ghi dòng kiểm toán: %v", err)
		}
	}
}

// exec chạy các câu bằng tài khoản quản trị, như kẻ đã chiếm PostgreSQL.
func (b *exportBench) exec(t *testing.T, statements ...string) {
	t.Helper()
	for _, s := range statements {
		if _, err := b.root.Exec(t.Context(), s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
}

// rewrite tính lại băm của mọi dòng từ số from tới hết, nên cả chuỗi liền trở lại: việc mà chỉ bản sao ngoài bắt được.
func (b *exportBench) rewrite(t *testing.T, from int64) {
	t.Helper()
	var head int64
	if err := b.root.QueryRow(t.Context(), "SELECT max(seq) FROM siem.audit_log").Scan(&head); err != nil {
		t.Fatal(err)
	}
	for seq := from; seq <= head; seq++ {
		b.exec(t, fmt.Sprintf(`UPDATE siem.audit_log AS l SET prev_hash = p.hash FROM siem.audit_log AS p WHERE l.seq = %d AND p.seq = l.seq - 1`, seq),
			fmt.Sprint(rehash, seq))
	}
}

// pass chạy đúng một bước chép, và trả thứ mà bước đó trả về. Khi after khác nil, bước bị "giết": ctx của nó bị huỷ
// đúng lúc bên nhận đã giữ các dòng mà mốc chưa dời.
func (b *exportBench) pass(t *testing.T) (audit.ExportReport, []audit.ExportProblem, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if b.after != nil {
		b.after = cancel
	}
	x := audit.NewExporter(audit.ExportConfig{
		DB: b.app, Log: slog.New(slog.DiscardHandler),
		Write: func(_ context.Context, rows []audit.Record) error {
			if b.fail != nil {
				return b.fail
			}
			for _, r := range rows {
				raw, err := r.Copy()
				if err != nil {
					return err
				}
				b.copies = append(b.copies, raw)
			}
			b.batches = append(b.batches, len(rows))
			if b.after != nil {
				b.after()
			}
			return nil
		},
		Restored: func(_ context.Context, _ pgx.Tx, r audit.Restoration, by string) error {
			b.told = append(b.told, fmt.Sprintf("%s %d", by, r.AfterSeq))
			return nil
		},
		Place: func(context.Context) audit.Place { return audit.PlaceSameHost },
	})
	// Giao dịch thường thay cho lease.Held.Tx: việc bên mất quyền không commit được là chuyện của gói lease.
	step, err := x.Step(ctx, func(ctx context.Context, f func(pgx.Tx) error) error { return pgx.BeginFunc(ctx, b.app, f) })
	return step.Report, step.Problems, err
}

// healthy chạy một lượt và đòi nó tốt, không mở sự cố nào, và chép tới dòng seq.
func (b *exportBench) healthy(t *testing.T, seq int64) {
	t.Helper()
	rep, problems, err := b.pass(t)
	if err != nil || len(problems) != 0 || rep.Seq != seq || rep.Waiting != 0 || rep.Place != audit.PlaceSameHost {
		t.Fatalf("lượt chép = %+v, sự cố %+v, lỗi %v; muốn chép tới dòng %d", rep, problems, err, seq)
	}
}

// compare đọc bản sao rồi so với bảng, đúng thứ tự mà siemctl làm.
func (b *exportBench) compare(t *testing.T) audit.Comparison {
	t.Helper()
	var copies audit.Copies
	for _, raw := range b.copies {
		copies.Add(raw)
	}
	got, err := audit.Compare(t.Context(), b.root, &copies, time.Now(), week)
	if err != nil {
		t.Fatalf("Compare: %v", err)
	}
	return got
}

// seqs trả số thứ tự của các dòng.
func seqs(rows []audit.Row) []int64 {
	out := make([]int64, len(rows))
	for i, r := range rows {
		out[i] = r.Seq
	}
	return out
}

// problemKeys trả khoá các sự cố, thêm "!" khi gấp.
func problemKeys(problems []audit.ExportProblem) []string {
	out := []string{}
	for _, p := range problems {
		k := p.Key
		if p.Urgent {
			k += "!"
		}
		out = append(out, k)
	}
	return out
}

// TestAudit_Export: lượt đầu chép cả bảng, lượt sau chỉ chép phần mới, và bản sao khớp. Dòng trong bản sao giữ nguyên
// byte: chữ có dấu, "<", và detail là chuỗi.
func TestAudit_Export(t *testing.T) {
	t.Parallel()
	b := newExportBench(t)
	b.healthy(t, 0) // bảng trống
	b.add(t, "<tệp> & đường", 3)
	b.healthy(t, 3)
	b.add(t, "b", 2)
	if got := b.compare(t); !got.OK() || got.Rows != 5 || got.Matched != 3 || got.First != 1 || got.Exported != 3 {
		t.Errorf("còn 2 dòng chờ: %+v", got)
	}
	b.healthy(t, 5)
	if diff := cmp.Diff([]int{3, 2}, b.batches); diff != "" {
		t.Errorf("số dòng mỗi lần chép (-muốn +nhận):\n%s", diff)
	}
	if got := b.compare(t); !got.OK() || got.Matched != 5 {
		t.Errorf("chép xong: %+v", got)
	}
	if s := string(b.copies[0]); !strings.Contains(s, `"object":"<tệp> & đường"`) || !strings.Contains(s, `"detail":"{\"verdict\":\"benign\"}"`) {
		t.Errorf("dòng trong bản sao: %s", s)
	}
}

// TestAudit_ExportKilled_INV11: tiến trình chết sau khi Kafka đã giữ các dòng mà mốc chưa kịp dời. Lượt sau chép lại
// đúng những dòng đó và chúng mang đúng mã cũ, nên bản sao có hai bản vật lý mà không dòng nào bị đếm hai lần.
func TestAudit_ExportKilled_INV11(t *testing.T) {
	t.Parallel()
	b := newExportBench(t)
	b.add(t, "a", 3)
	b.after = func() {} // pass thay nó bằng việc huỷ lượt đang chạy
	if _, _, err := b.pass(t); !errors.Is(err, context.Canceled) {
		t.Fatalf("lượt bị giết trả %v, muốn context.Canceled", err)
	}
	b.after = nil
	b.healthy(t, 3)
	if len(b.copies) != 6 {
		t.Fatalf("bản sao có %d dòng vật lý, muốn 6: bài này phải có dòng chép hai lần", len(b.copies))
	}
	distinct := map[ids.EventID]bool{}
	for _, raw := range b.copies {
		var c struct {
			Seq  uint64     `json:"seq"`
			Hash audit.Hash `json:"hash"`
		}
		if err := json.Unmarshal(raw, &c); err != nil {
			t.Fatal(err)
		}
		distinct[ids.AuditEventID(testkit.InstallID, c.Seq, c.Hash)] = true
	}
	if len(distinct) != 3 {
		t.Errorf("%d mã sự kiện khác nhau, muốn 3", len(distinct))
	}
	if got := b.compare(t); !got.OK() || got.Matched != 3 {
		t.Errorf("so với bản sao: %+v", got)
	}
}

// TestAudit_ExportStuck_INV06: Kafka không nhận thì mốc đứng yên và báo cáo vẫn nói còn bao nhiêu dòng chờ; quá 5 phút
// thì thành sự cố. Kafka sống lại thì chép tiếp và sự cố hết.
func TestAudit_ExportStuck_INV06(t *testing.T) {
	t.Parallel()
	b := newExportBench(t)
	b.add(t, "a", 2)
	b.fail = errors.New("Kafka không trả lời")
	rep, problems, err := b.pass(t)
	if err != nil || rep.Seq != 0 || rep.Waiting != 2 || rep.Oldest.IsZero() || len(problems) != 0 {
		t.Errorf("vừa hỏng: %+v, sự cố %v, lỗi %v; muốn 2 dòng chờ và chưa có sự cố", rep, problems, err)
	}
	// Dòng đã nằm đó 6 phút.
	b.exec(t, "UPDATE siem.audit_log SET at = at - interval '6 minutes'")
	b.rewriteFirst(t)
	rep, problems, err = b.pass(t)
	if diff := cmp.Diff([]string{"audit-copy-late"}, problemKeys(problems)); diff != "" || err != nil || rep.Seq != 0 {
		t.Errorf("sau 6 phút: %+v, lỗi %v, sự cố (-muốn +nhận):\n%s", rep, err, diff)
	}
	b.fail = nil
	b.healthy(t, 2)
}

// rewriteFirst tính lại băm của cả bảng, kể cả dòng đầu.
func (b *exportBench) rewriteFirst(t *testing.T) {
	t.Helper()
	b.exec(t, rehash+"1")
	b.rewrite(t, 2)
}

// TestAudit_ExportStopsAtBreak_T07: chuỗi gãy ở phần chưa chép. Phần trước chỗ gãy vẫn ra bản sao, việc chép dừng ở đó và
// mở sự cố gấp, mỗi lượt đều vậy tới khi có người xem.
func TestAudit_ExportStopsAtBreak_T07(t *testing.T) {
	t.Parallel()
	b := newExportBench(t)
	b.add(t, "a", 5)
	b.exec(t, "UPDATE siem.audit_log SET actor = 'truc-2' WHERE seq = 4")
	for range 2 {
		rep, problems, err := b.pass(t)
		if diff := cmp.Diff([]string{"audit-chain-broken!"}, problemKeys(problems)); diff != "" || err != nil || rep.Seq != 3 || !rep.Stopped {
			t.Fatalf("lượt chép = %+v, lỗi %v, sự cố (-muốn +nhận):\n%s", rep, err, diff)
		}
		if !strings.Contains(problems[0].Text, "dòng 4") {
			t.Errorf("sự cố không nêu dòng gãy: %s", problems[0].Text)
		}
	}
	if len(b.copies) != 3 {
		t.Errorf("bản sao có %d dòng, muốn 3 dòng đứng trước chỗ gãy", len(b.copies))
	}
}

// TestAudit_TamperedRowWithCopy_T07 là phần hai của TestAudit_TamperedRow_T07: kẻ chiếm PostgreSQL tính lại cả chuỗi, nên
// so các dòng với nhau không thấy gì. Bản sao thấy, và chỉ đúng dòng đầu tiên bị đụng.
func TestAudit_TamperedRowWithCopy_T07(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		tamper func(t *testing.T, b *exportBench)
		gone   []int64
		stops  bool // việc chép cũng phải dừng
	}{
		{"sửa một dòng rồi tính lại cả chuỗi", func(t *testing.T, b *exportBench) {
			b.exec(t, "UPDATE siem.audit_log SET actor = 'truc-2' WHERE seq = 3")
			b.rewrite(t, 3)
		}, []int64{3, 4, 5}, true},
		{"cắt hai dòng cuối", func(t *testing.T, b *exportBench) {
			b.exec(t, "DELETE FROM siem.audit_log WHERE seq >= 4")
		}, []int64{4, 5}, true},
		{"cắt hai dòng cuối rồi ghi tiếp", func(t *testing.T, b *exportBench) {
			b.exec(t, "DELETE FROM siem.audit_log WHERE seq >= 4")
			b.add(t, "khac", 4)
		}, []int64{4, 5}, true},
		{"viết lại đuôi rồi kéo mốc lùi để chép đè", func(t *testing.T, b *exportBench) {
			b.exec(t, "UPDATE siem.audit_log SET actor = 'truc-2' WHERE seq = 5")
			b.rewrite(t, 5)
			b.exec(t, "UPDATE siem.audit_export SET seq = 4, hash = (SELECT hash FROM siem.audit_log WHERE seq = 4)")
			b.healthy(t, 5)
		}, []int64{5}, false},
		{"xoá sạch bảng", func(t *testing.T, b *exportBench) {
			b.exec(t, "TRUNCATE siem.audit_log")
		}, []int64{1, 2, 3, 4, 5}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b := newExportBench(t)
			b.add(t, "a", 5)
			b.healthy(t, 5)
			tt.tamper(t, b)
			if rep := verify(t, b.api); rep.Broken != 0 {
				t.Fatalf("kiểm chuỗi thấy gãy ở %d: bài này cần một chuỗi liền", rep.Broken)
			}
			got := b.compare(t)
			if diff := cmp.Diff(tt.gone, seqs(got.Gone)); diff != "" || got.OK() {
				t.Errorf("OK = %v, các dòng chỉ còn ở bản sao (-muốn +nhận):\n%s", got.OK(), diff)
			}
			_, problems, err := b.pass(t)
			if stops := slices.Equal(problemKeys(problems), []string{"audit-rewritten!"}); stops != tt.stops || err != nil {
				t.Errorf("việc chép: sự cố %v, lỗi %v; muốn dừng = %v", problems, err, tt.stops)
			}
		})
	}
}

// TestAudit_CopyIncomplete_T07: kẻ chiếm PostgreSQL đẩy mốc qua mấy dòng để chúng không bao giờ ra bản sao; và kẻ sửa
// được kho sự kiện thì sửa một dòng của bản sao. Cả hai đều lộ.
func TestAudit_CopyIncomplete_T07(t *testing.T) {
	t.Parallel()
	b := newExportBench(t)
	b.add(t, "a", 2)
	b.healthy(t, 2)
	b.add(t, "b", 2)
	b.exec(t, "UPDATE siem.audit_export SET seq = 4, hash = (SELECT hash FROM siem.audit_log WHERE seq = 4)")
	b.add(t, "c", 1)
	b.healthy(t, 5)
	if got := b.compare(t); !got.OK() {
		t.Errorf("dòng vừa ghi còn có thể đang trên đường vào kho: %+v", got)
	}
	var copies audit.Copies
	for _, raw := range b.copies {
		copies.Add(raw)
	}
	copies.Add([]byte(strings.Replace(string(b.copies[1]), "truc-1", "truc-9", 1)))
	copies.Add([]byte("không phải JSON"))
	got, err := audit.Compare(t.Context(), b.root, &copies, time.Now().Add(2*time.Hour), week)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Missing, []int64{3, 4}) || !slices.Equal(got.Altered, []int64{2}) || got.Broken != 1 || got.OK() {
		t.Errorf("sau hai giờ: thiếu %v, bị sửa %v, hỏng %d, OK %v; muốn [3 4], [2], 1, false", got.Missing, got.Altered, got.Broken, got.OK())
	}
	// Dòng cũ hơn hạn giữ log thì kho đã xoá đúng luật.
	copies = audit.Copies{}
	for _, raw := range b.copies {
		copies.Add(raw)
	}
	if got, err := audit.Compare(t.Context(), b.root, &copies, time.Now().Add(week+time.Hour), week); err != nil || !got.OK() {
		t.Errorf("hết hạn giữ: %+v, %v", got, err)
	}
}

// restore làm việc của một lần khôi phục từ bản sao lưu: bảng và mốc về đúng lúc chụp, ở dòng seq.
func (b *exportBench) restore(t *testing.T, seq int64) {
	t.Helper()
	b.exec(t, fmt.Sprintf("DELETE FROM siem.audit_log WHERE seq > %d", seq),
		fmt.Sprintf("UPDATE siem.audit_export SET seq = %d, hash = (SELECT hash FROM siem.audit_log WHERE seq = %d)", seq, seq))
}

// declare ghi lời khai khôi phục như siemctl: tính từ phép so, trong giao dịch của dòng kiểm toán.
func (b *exportBench) declare(t *testing.T) audit.Restoration {
	t.Helper()
	r, ok, err := b.compare(t).Undeclared()
	if err != nil || !ok {
		t.Fatalf("Undeclared = %v, %v; muốn có thứ để khai", ok, err)
	}
	if err := audit.Do(t.Context(), b.root, func(tx pgx.Tx) (audit.Entry, error) {
		return audit.Entry{Actor: "cli:root", Action: audit.RestoredAction, Result: audit.OK, Detail: r}, audit.Rejoin(t.Context(), tx, r)
	}); err != nil {
		t.Fatalf("khai khôi phục: %v", err)
	}
	return r
}

// TestAudit_DeclaredRestore_T66: khôi phục rồi thì phép so đỏ tới khi có người khai. Khai xong thì nó nói đúng những dòng
// đã mất và ai khai; việc chép kể lời khai ra các kênh. Lời khai không tha lần viết lại nào sau nó.
func TestAudit_DeclaredRestore_T66(t *testing.T) {
	t.Parallel()
	b := newExportBench(t)
	b.add(t, "a", 6)
	b.healthy(t, 6)
	b.restore(t, 4)
	b.add(t, "sau", 1) // dòng 5 mới, khác dòng 5 đã chép
	b.healthy(t, 5)
	if got := b.compare(t); got.OK() || !slices.Equal(seqs(got.Gone), []int64{5, 6}) || got.Restored != nil {
		t.Fatalf("chưa khai: %+v", got)
	}
	if r := b.declare(t); r.AfterSeq != 4 || len(r.Lost) != 1 || r.Lost[0].Seq != 6 {
		t.Errorf("lời khai = %+v, muốn lùi về 4, một nhánh kết thúc ở 6", r)
	}
	got := b.compare(t)
	if !got.OK() || len(got.Restored) != 1 || got.Restored[0].By != "cli:root" || got.Restored[0].AfterSeq != 4 ||
		!slices.Equal(seqs(got.Restored[0].Rows), []int64{5, 6}) {
		t.Fatalf("đã khai: %+v", got)
	}
	b.healthy(t, 6) // dòng 6 mới là chính lời khai
	if diff := cmp.Diff([]string{"cli:root 4"}, b.told); diff != "" {
		t.Errorf("lời khai đã kể (-muốn +nhận):\n%s", diff)
	}
	if _, ok, err := b.compare(t).Undeclared(); ok || err != nil {
		t.Errorf("không còn gì để khai mà Undeclared = %v, %v", ok, err)
	}

	// Kẻ chiếm PostgreSQL viết lại dòng 5 mới: nó nằm sau after_seq, nhưng không nằm trên nhánh đã khai.
	b.exec(t, "UPDATE siem.audit_log SET actor = 'truc-2' WHERE seq = 5")
	b.rewrite(t, 5)
	if got := b.compare(t); got.OK() || !slices.Equal(seqs(got.Gone), []int64{5, 6}) {
		t.Errorf("viết lại sau lời khai mà OK = %v, Gone = %v", got.OK(), seqs(got.Gone))
	}
}

// TestAudit_RejoinAfterPartialRestore: chỉ bảng kiểm toán bị lùi, mốc thì không, nên việc chép dừng. Lời khai kéo mốc về
// chỗ tách nhau và việc chép đi tiếp.
func TestAudit_RejoinAfterPartialRestore(t *testing.T) {
	t.Parallel()
	b := newExportBench(t)
	b.add(t, "a", 4)
	b.healthy(t, 4)
	b.exec(t, "DELETE FROM siem.audit_log WHERE seq > 2")
	if rep, problems, err := b.pass(t); err != nil || !rep.Stopped || !slices.Equal(problemKeys(problems), []string{"audit-rewritten!"}) {
		t.Fatalf("mốc trỏ vào dòng đã mất: %+v, %v, %v", rep, problems, err)
	}
	if got := b.compare(t); !got.Stale || got.OK() {
		t.Errorf("Stale = %v, OK = %v", got.Stale, got.OK())
	}
	b.declare(t)
	b.healthy(t, 3)
	if got := b.compare(t); !got.OK() || got.Matched != 3 {
		t.Errorf("sau khi khai: %+v", got)
	}
}

// TestAudit_ExportMarkGrants_T05: siem_app dời được mốc mà không xoá được nó, siem_api chỉ đọc.
func TestAudit_ExportMarkGrants_T05(t *testing.T) {
	t.Parallel()
	b := newExportBench(t)
	b.add(t, "a", 1)
	b.healthy(t, 1)
	for _, tt := range []struct {
		role string
		pool *pgxpool.Pool
		sql  string
	}{
		{"siem_app", b.app, "DELETE FROM siem.audit_export"},
		{"siem_app", b.app, "UPDATE siem.audit_export SET only_row = true"},
		{"siem_api", b.api, "UPDATE siem.audit_export SET seq = 0"},
	} {
		if _, err := tt.pool.Exec(t.Context(), tt.sql); err == nil || !strings.Contains(err.Error(), "42501") {
			t.Errorf("%s chạy %q: %v, muốn bị từ chối quyền", tt.role, tt.sql, err)
		}
	}
	var seq int64
	if err := b.api.QueryRow(t.Context(), "SELECT seq FROM siem.audit_export").Scan(&seq); err != nil || seq != 1 {
		t.Errorf("siem_api đọc mốc = %d, %v", seq, err)
	}
}
