package recovery

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/s3x"
)

// TestParseInfo: câu trả lời thật của pgBackRest 2.60.1. Kho chết thì lệnh vẫn thoát 0 và danh sách trống; không nhìn mã trạng thái
// thì đó trông như "chưa có bản nào".
func TestParseInfo(t *testing.T) {
	t.Parallel()
	good, err := os.ReadFile("testdata/info-ok.json")
	if err != nil {
		t.Fatal(err)
	}
	stop := time.Unix(1798202408, 0).UTC()
	one := []Backup{{Label: "20261225-124005F", Start: stop.Add(-3 * time.Second), Stop: stop, Size: 32336928, Bytes: 3856544}}
	const dead = `[{"archive":[],"backup":[],"name":"siem","repo":[{"key":1,"status":{"code":99,"message":"[HostConnectError] unable to get address for 'kho'"}}],"status":{"code":99,"message":"other"}}]`
	for _, tt := range []struct {
		name, in, wantErr string
		want              []Backup
	}{
		{name: "một bản", in: string(good), want: one},
		{name: "bản hỏng và bản tăng dần thì bỏ", in: strings.Replace(string(good), `"backup": [`, `"backup": [
{"label":"20261226-000000F","type":"full","error":true,"timestamp":{"start":1,"stop":2}},
{"label":"20261225-124005F_20261226-000000I","type":"incr","error":false,"timestamp":{"start":1,"stop":2}},`, 1), want: one},
		{name: "chưa có gì của bản cài", in: `[{"backup":[],"name":"siem","status":{"code":1,"message":"missing stanza path"}}]`},
		{name: "chưa có bản nào", in: `[{"backup":[],"name":"siem","status":{"code":2,"message":"no valid backups"}}]`},
		{name: "của bản cài khác", in: strings.Replace(string(good), `"name": "siem"`, `"name": "khac"`, 1)},
		{name: "kho chết", in: dead, wantErr: "HostConnectError"},
		{name: "khoá mã hoá sai, câu lỗi có byte rác", in: strings.Replace(dead, "[HostConnectError] unable to get address for 'kho'", "[FormatError] unable to load info file: \x19\x1b[2J\xff\x01", 1), wantErr: "unable to load info file: "},
		{name: "không phải JSON", in: "ERROR: ...", wantErr: "unreadable answer"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := parseInfo([]byte(tt.in))
			if (err != nil) != (tt.wantErr != "") || err != nil && !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("parseInfo() lỗi %v, muốn %q", err, tt.wantErr)
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("parseInfo() (-muốn +được):\n%s", diff)
			}
			if err != nil && strings.ContainsFunc(err.Error(), func(r rune) bool { return r < ' ' || r == '\uFFFD' }) {
				t.Errorf("câu lỗi mang byte rác ra terminal (T-42): %q", err)
			}
		})
	}
}

// TestBackup_Commands_T11: các lệnh đi đúng thứ tự, vào đúng container, bằng tài khoản postgres; hỏng ở đâu thì dừng ở đó. Không
// tham số nào mang bí mật: danh sách tiến trình của máy ai cũng đọc được.
func TestBackup_Commands_T11(t *testing.T) {
	t.Parallel()
	good, err := os.ReadFile("testdata/info-ok.json")
	if err != nil {
		t.Fatal(err)
	}
	broken := errors.New("kho không trả lời")
	for _, failAt := range []string{"", "stanza-create", "backup", "info"} {
		var calls []string
		pg := PgBackRest{Container: "c-postgres-1", Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			calls = append(calls, name+" "+strings.Join(args, " "))
			if failAt != "" && args[len(args)-1] == failAt {
				return nil, broken
			}
			return good, nil
		}}
		b, err := pg.Backup(t.Context())
		const in = "docker exec --user postgres c-postgres-1 pgbackrest --stanza=siem "
		want := []string{in + "stanza-create", in + "--type=full backup", in + "--output=json info"}
		if failAt != "" {
			if !errors.Is(err, broken) {
				t.Errorf("hỏng ở %s: lỗi %v", failAt, err)
			}
			want = want[:slices.IndexFunc(want, func(s string) bool { return strings.HasSuffix(s, " "+failAt) })+1]
		} else if err != nil || b.Label != "20261225-124005F" || b.Count != 1 {
			t.Errorf("Backup() = %+v, %v", b, err)
		}
		if diff := cmp.Diff(want, calls); diff != "" {
			t.Errorf("hỏng ở %q (-muốn +được):\n%s", failAt, diff)
		}
	}
}

// TestExec: lỗi nói mã thoát và dòng cuối mà chương trình in; hết hạn thì nói là hết hạn, không phải "signal: killed".
func TestExec(t *testing.T) {
	t.Parallel()
	out, err := ExecEnv("CHAO=xin chào")(t.Context(), "sh", "-c", `printf '%s' "$CHAO"`)
	if err != nil || string(out) != "xin chào" {
		t.Errorf("Exec = %q, %v", out, err)
	}
	_, err = Exec(t.Context(), "sh", "-c", "echo dòng đầu >&2; echo dòng cuối >&2; exit 7")
	if err == nil || !strings.Contains(err.Error(), "exit code 7: dòng cuối") {
		t.Errorf("thoát 7: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := Exec(ctx, "sleep", "30"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("quá hạn: %v, muốn DeadlineExceeded", err)
	}
	if _, err := Exec(t.Context(), "khong-co-lenh-nay"); err == nil {
		t.Error("chương trình không có mà không lỗi")
	}
}

// TestProblems: chỉ có sự cố khi đang bật, còn đoạn chưa ra được, và đã lâu. Hai mốc 10 phút và 1 giờ của LLD 05 mục 3.14.
func TestProblems(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name         string
		w            WAL
		want, urgent bool
	}{
		{"chưa bật sao lưu", WAL{Pending: true, Age: 5 * time.Hour, Awake: 5 * time.Hour}, false, false},
		{"không ai ghi suốt đêm", WAL{On: true, Age: 9 * time.Hour, Awake: 9 * time.Hour}, false, false},
		{"trễ 9 phút", WAL{On: true, Pending: true, Age: 9 * time.Minute, Awake: 9 * time.Minute}, false, false},
		{"trễ 10 phút", WAL{On: true, Pending: true, Age: 10 * time.Minute, Awake: 10 * time.Minute}, true, false},
		{"trễ tám giờ, bảy giờ 58 phút là tắt máy", WAL{On: true, Pending: true, Age: 8 * time.Hour, Awake: 2 * time.Minute}, false, false},
		{"trễ 1 giờ", WAL{On: true, Pending: true, Age: time.Hour, Awake: time.Hour}, true, true},
	} {
		if p := tt.w.Problems(); (len(p) == 1) != tt.want || tt.want && p[0].Urgent != tt.urgent {
			t.Errorf("%s: %+v", tt.name, p)
		}
	}
	for age, want := range map[time.Duration]int{25 * time.Hour: 0, 50 * time.Hour: 1} {
		if p := BackupProblems(lease.Status{LastOK: time.Now(), Age: age}, true); len(p) != want {
			t.Errorf("bản gần nhất %s tuổi: %+v, muốn %d sự cố", age, p, want)
		}
	}
	// Có dòng trạng thái mà chưa lần nào đạt: sao lưu đã chạy và hỏng suốt. WAL vẫn ra đều, nên không chỗ nào khác nói.
	if p := BackupProblems(lease.Status{Age: 50 * time.Hour}, true); len(p) != 1 || !p[0].Urgent || !strings.Contains(p[0].Text, "chưa ra bản nào") {
		t.Errorf("chạy 50 giờ mà chưa lần nào đạt: %+v, muốn một sự cố gấp", p)
	}
	if p := BackupProblems(lease.Status{LastOK: time.Now(), Age: 72 * time.Hour}, false); len(p) != 0 {
		t.Errorf("vừa bật máy sau ba ngày, bản sao lưu đang chạy bù: %+v", p)
	}
	if p := BackupProblems(lease.Status{Age: time.Hour}, true); len(p) != 0 {
		t.Errorf("lần đầu vừa hỏng: %+v", p)
	}
}

// TestBackupProblems_RepoSize: báo từ 80% chỗ dành cho kho PostgreSQL; chưa đo được hay không đặt thì không báo. Vừa cũ vừa gần đầy thì có cả hai.
func TestBackupProblems_RepoSize(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		b    Backup
		age  time.Duration
		want []string
	}{
		{name: "79%", b: Backup{Stored: 799e6, MaxStored: 1000e6}},
		{name: "80%", b: Backup{Stored: 800e6, MaxStored: 1000e6}, want: []string{"backup-nearly-full"}},
		{name: "không đặt", b: Backup{Stored: 800e6}},
		{name: "chưa đo được", b: Backup{MaxStored: 1000e6}},
		{name: "vừa cũ vừa gần đầy", b: Backup{Stored: 2000e6, MaxStored: 1000e6}, age: 50 * time.Hour, want: []string{"backup-nearly-full", "backup-late"}},
	} {
		raw, err := json.Marshal(tt.b)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, p := range BackupProblems(lease.Status{LastOK: time.Now(), Age: tt.age, Report: raw}, true) {
			got = append(got, p.Key)
		}
		if diff := cmp.Diff(tt.want, got); diff != "" {
			t.Errorf("%s (-muốn +được):\n%s", tt.name, diff)
		}
	}
}

// versions là một bucket chỉ biết liệt kê; err khác nil thì danh sách đứt ở cuối.
type versions struct {
	sizes []int64
	err   error
}

// Versions cài Lister.
func (v versions) Versions(context.Context, string) iter.Seq2[s3x.Version, error] {
	return func(yield func(s3x.Version, error) bool) {
		for _, n := range v.sizes {
			if !yield(s3x.Version{Size: n}, nil) {
				return
			}
		}
		if v.err != nil {
			yield(s3x.Version{}, v.err)
		}
	}
}

// TestRepoBytes: cộng mọi phiên bản; danh sách đứt là lỗi chứ không phải một con số nhỏ hơn thật.
func TestRepoBytes(t *testing.T) {
	t.Parallel()
	if n, err := RepoBytes(t.Context(), versions{sizes: []int64{5, 0, 7}}); n != 12 || err != nil {
		t.Errorf("RepoBytes = %d, %v; muốn 12", n, err)
	}
	cut := errors.New("đứt")
	if n, err := RepoBytes(t.Context(), versions{sizes: []int64{5}, err: cut}); n != 0 || !errors.Is(err, cut) {
		t.Errorf("danh sách đứt: %d, %v; muốn lỗi", n, err)
	}
}

// TestKitNotice: nhắc khi chưa kiểm lần nào, khi đã quá 90 ngày, và khi phiếu thiếu mục mới. Câu nhắc cũng là một sự cố nhẹ.
func TestKitNotice(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	full := json.RawMessage(`{"items":6}`)
	for _, tt := range []struct {
		name string
		s    lease.Status
		want string
	}{
		{"chưa lần nào", lease.Status{Age: day}, "CHƯA ĐƯỢC KIỂM"},
		{"90 ngày", lease.Status{LastOK: time.Now(), Age: 90 * day, Report: full}, ""},
		{"91 ngày", lease.Status{LastOK: time.Now(), Age: 91 * day, Report: full}, "đã 91 ngày"},
		{"phiếu in trước khi có mục 6", lease.Status{LastOK: time.Now(), Age: day}, "ĐÃ CŨ"},
	} {
		if got := KitNotice(tt.s); (got == "") != (tt.want == "") || !strings.Contains(got, tt.want) {
			t.Errorf("%s: %q, muốn có %q", tt.name, got, tt.want)
		}
		if got := KitProblems(tt.s); (len(got) == 1) != (tt.want != "") || len(got) == 1 && (got[0].Key != "kit-unchecked" || got[0].Urgent) {
			t.Errorf("%s: sự cố %+v", tt.name, got)
		}
	}
}

// TestPgConf_RoundTrip: thứ storage.sh và phiếu cần đọc lại từ secret.conf ra đúng như đã ghi; trường trống thì không có dòng nào.
func TestPgConf_RoundTrip(t *testing.T) {
	t.Parallel()
	c := PgConf{Endpoint: "s3.vi-du", Region: "r", Bucket: "kho", AccessKey: "a", SecretKey: "b=c", CipherPass: "d=="}
	text := c.Text()
	if bucket, cipher := ReadPgConf("# repo1-s3-bucket=cu\n" + text); bucket != "kho" || cipher.Reveal() != "d==" {
		t.Errorf("đọc lại ra %q, %q từ:\n%s", bucket, cipher.Reveal(), text)
	}
	if strings.Contains(text, "ca-file") || !strings.HasPrefix(text, "[global]\n") {
		t.Errorf("secret.conf:\n%s", text)
	}
}

// TestExec_GrandchildHoldsPipe: huỷ thì phải về, kể cả khi một tiến trình cháu còn giữ ống dẫn, như `docker compose` chạy dưới `docker`. Không
// thì hạn của cả lượt khôi phục thử hết rồi mà việc dọn vẫn chưa được bắt đầu.
func TestExec_GrandchildHoldsPipe(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := Exec(ctx, "sh", "-c", "sleep 30 & wait")
	if took := time.Since(start); !errors.Is(err, context.DeadlineExceeded) || took > pipeGrace+5*time.Second {
		t.Errorf("về sau %s với %v, muốn hết hạn sau khoảng %s", took, err, pipeGrace)
	}
}
