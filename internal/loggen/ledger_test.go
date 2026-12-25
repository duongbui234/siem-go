package loggen

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/ids"
)

// spyLedger là sổ giả: giữ nội dung và ghi lại thứ tự mọi việc vào steps, chung với cửa nhận giả.
type spyLedger struct {
	bytes.Buffer
	steps   *[]string
	syncErr error
}

// Write chép p vào bộ nhớ.
func (s *spyLedger) Write(p []byte) (int, error) {
	*s.steps = append(*s.steps, "ghi")
	return s.Buffer.Write(p)
}

// Sync trả lỗi đã đặt sẵn.
func (s *spyLedger) Sync() error {
	*s.steps = append(*s.steps, "sync")
	return s.syncErr
}

// feed đưa n bản ghi sshd vào một kênh đã đóng.
func feed(n int) <-chan Record {
	in := make(chan Record, n)
	for range n {
		in <- Record{Kind: KindSSHD, App: "sshd", Host: "bastion-01", Message: "Failed password for \xffroot<&>"}
	}
	close(in)
	return in
}

// mustEncoder trả bộ mã hoá rfc5424.
func mustEncoder(t *testing.T) Encoder {
	t.Helper()
	enc, err := NewEncoder("rfc5424")
	if err != nil {
		t.Fatal(err)
	}
	return enc
}

// TestLedger_SyncedBeforeNextBatch: thứ tự là gửi, ghi, Sync, rồi mới gửi lô kế. Lô bị 503 thì chưa vào sổ
// cho tới lúc nhận 200, và vào đúng một lần. Sổ đọc lại ra đúng byte đã gửi, kể cả byte không phải UTF-8,
// nên event_id tính lại từ sổ bằng event_id mà cửa nhận tính.
func TestLedger_SyncedBeforeNextBatch(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var steps []string
		book := &spyLedger{steps: &steps}
		door := &fakeDoor{answer: func(n, lines int) (reply, error) {
			if n == 1 {
				steps = append(steps, "503")
				return reply{status: 503}, nil
			}
			steps = append(steps, "200")
			return ok(lines), nil
		}}
		s := testSender(t, door, func(c *HTTPConfig) { c.Batch, c.Ledger = 2, book })
		if _, err := s.Send(context.Background(), nil, mustEncoder(t), feed(5)); err != nil {
			t.Fatal(err)
		}
		want := []string{"200", "ghi", "sync", "503", "200", "ghi", "sync", "200", "ghi", "sync"}
		if !slices.Equal(steps, want) {
			t.Errorf("thứ tự %v, muốn %v", steps, want)
		}

		entries, err := ReadLedger(&book.Buffer)
		if err != nil {
			t.Fatal(err)
		}
		reqs := door.requests()
		reqs = slices.Delete(reqs, 1, 2) // lần bị 503; lần gửi lại mang cùng mã và cùng byte
		if len(entries) != len(reqs) {
			t.Fatalf("sổ có %d lô, cửa nhận %d", len(entries), len(reqs))
		}
		install := uuid.New()
		for i, e := range entries {
			if e.Batch != reqs[i].key || string(e.Body) != reqs[i].body || e.Lines != strings.Count(reqs[i].body, "\n") {
				t.Errorf("lô %d trong sổ khác thứ đã gửi: %+v", i, e)
			}
			first, _, _ := bytes.Cut(e.Body, []byte("\n"))
			sent, _, _ := strings.Cut(reqs[i].body, "\n")
			if ids.HTTPEventID(install, "nen", e.Batch, 0, first) != ids.HTTPEventID(install, "nen", reqs[i].key, 0, []byte(sent)) {
				t.Errorf("lô %d: event_id tính từ sổ khác event_id của cửa nhận", i)
			}
		}
	})
}

// TestLedger_SyncFailureStops: Sync hỏng thì dừng cả lượt. Gửi tiếp là gửi những lô không có trong sổ, và
// bài so sổ sẽ không biết mà đòi.
func TestLedger_SyncFailureStops(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		full := errors.New("disk is gone")
		var steps []string
		door := &fakeDoor{answer: func(_, lines int) (reply, error) { return ok(lines), nil }}
		s := testSender(t, door, func(c *HTTPConfig) { c.Batch, c.Ledger = 1, &spyLedger{steps: &steps, syncErr: full} })
		st, err := s.Send(context.Background(), nil, mustEncoder(t), feed(4))
		if !errors.Is(err, full) {
			t.Fatalf("Send() = %v, muốn lỗi của Sync", err)
		}
		if n := len(door.requests()); n != 1 || st.Batches != 0 {
			t.Errorf("đã gửi %d lô, đếm %d; muốn dừng ngay sau lô đầu và không đếm nó", n, st.Batches)
		}
	})
}

// TestReadLedger: dòng cuối dở thì bỏ, dòng giữa hỏng thì lỗi nêu số dòng.
func TestReadLedger(t *testing.T) {
	t.Parallel()
	const good = `{"batch":"a","lines":1,"body":"eAo="}` + "\n"
	tests := []struct {
		name, in, wantErr string
		want              int
	}{
		{name: "rỗng"},
		{name: "hai dòng", in: good + good, want: 2},
		{name: "dòng cuối dở", in: good + `{"batch":"b","li`, want: 1},
		{name: "chỉ có dòng dở", in: `{"batch"`},
		{name: "hỏng ở giữa", in: good + "???\n" + good, wantErr: "entry 2"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := ReadLedger(strings.NewReader(tt.in))
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("ReadLedger() = %v, muốn lỗi có %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || len(got) != tt.want {
				t.Errorf("ReadLedger() = %d dòng, %v; muốn %d", len(got), err, tt.want)
			}
		})
	}
}

// TestCreateLedger_KeepsOldOne: không ghi đè sổ của lượt trước.
func TestCreateLedger_KeepsOldOne(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "so.jsonl")
	f, err := CreateLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateLedger(path); !errors.Is(err, os.ErrExist) {
		t.Errorf("CreateLedger lần hai = %v, muốn os.ErrExist", err)
	}
}
