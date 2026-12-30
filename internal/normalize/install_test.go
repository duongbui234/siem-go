package normalize_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// TestProcess_InstallID: mã của mình thì sự kiện chép nguyên mã và cách xác thực; mã sai dạng hay
// source_auth lạ vào topic lỗi và không chặn đường; mã lạ trả *MismatchError nêu toạ độ, không có
// đầu ra nào để ghi.
func TestProcess_InstallID(t *testing.T) {
	t.Parallel()
	other := uuid.MustParse("0b9d6c1e-52a4-4f0f-8a37-c1d2e3f40516")
	line := []byte("<86>Nov 25 09:15:12 h sshd[1]: Accepted password for root from 10.0.0.1 port 1 ssh2")
	tests := []struct {
		name    string
		edit    func(*ingestv1.RawRecord)
		wantDLQ string // lý do trong DeadLetter; rỗng là không vào DLQ
		foreign bool   // mong *MismatchError
	}{
		{name: "mã của mình", edit: func(*ingestv1.RawRecord) {}},
		{name: "thiếu mã", edit: func(e *ingestv1.RawRecord) { e.InstallId = nil }, wantDLQ: "invalid install id"},
		{name: "mã 15 byte", edit: func(e *ingestv1.RawRecord) { e.InstallId = e.InstallId[:15] }, wantDLQ: "invalid install id"},
		{
			name: "không có source_auth", wantDLQ: "invalid source auth",
			edit: func(e *ingestv1.RawRecord) { e.SourceAuth = ingestv1.SourceAuth_SOURCE_AUTH_UNSPECIFIED },
		},
		{name: "source_auth lạ", edit: func(e *ingestv1.RawRecord) { e.SourceAuth = 99 }, wantDLQ: "invalid source auth"},
		{
			// "internal" dành cho thứ siem-go tự sinh, ghi thẳng vào events.norm. Một bản ghi thô mang nó
			// không đi qua cửa nhận nào, nên không được thành sự kiện.
			name: "bản ghi thô tự xưng internal", wantDLQ: "invalid source auth",
			edit: func(e *ingestv1.RawRecord) { e.SourceAuth = ingestv1.SourceAuth_SOURCE_AUTH_INTERNAL },
		},
		{name: "mã lạ", edit: func(e *ingestv1.RawRecord) { e.InstallId = other[:] }, foreign: true},
		{
			// Mã lạ thắng mọi lỗi phụ: không được lọt vào topic lỗi vì nguồn không có trong tệp nguồn.
			name: "mã lạ kèm nguồn lạ", foreign: true,
			edit: func(e *ingestv1.RawRecord) { e.InstallId, e.SourceId = other[:], "nope" },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			env := envelope(t, "web01", 0, line)
			tt.edit(env)
			res, err := newNormalizer(t).Process(t.Context(), record(t, env))
			var mismatch *install.MismatchError
			switch {
			case tt.foreign:
				if !errors.As(err, &mismatch) || mismatch.Got != other {
					t.Fatalf("Process = %v, muốn *MismatchError của %s", err, other)
				}
				for _, w := range []string{other.String(), testkit.InstallID.String(), "ingest.raw", "partition 3", "offset 42"} {
					if !strings.Contains(err.Error(), w) {
						t.Errorf("lỗi %q không nêu %s", err, w)
					}
				}
				if res.Events() != nil || res.DeadLetter != nil || res.Skipped != normalize.SkipNone {
					t.Errorf("Result = %+v, muốn rỗng: không được ghi gì", res)
				}
			case err != nil:
				t.Fatalf("Process: %v", err)
			case tt.wantDLQ != "":
				if res.DeadLetter == nil || res.DeadLetter.GetError() != tt.wantDLQ {
					t.Fatalf("Result = %+v, muốn DLQ %q", res, tt.wantDLQ)
				}
				if !bytes.Equal(res.DeadLetter.GetInstallId(), testkit.InstallID[:]) {
					t.Errorf("thư lỗi mang mã %x, muốn mã của bản cài ghi nó", res.DeadLetter.GetInstallId())
				}
			default:
				ev := res.Event
				if ev == nil || !bytes.Equal(ev.GetInstallId(), testkit.InstallID[:]) || ev.GetSourceAuth() != ingestv1.SourceAuth_SOURCE_AUTH_MTLS {
					t.Fatalf("Event = %v, muốn chép install_id và source_auth", ev)
				}
			}
		})
	}
}
