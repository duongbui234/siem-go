package framing_test

import (
	"bytes"
	"errors"
	"io"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/ingest/framing"
)

// frame là bản sao Frame để so bằng cmp (Data của Frame bị dùng lại sau mỗi Next).
type frame struct {
	Data      string
	Truncated bool
	Size      int
}

// readAll đọc tới lỗi đầu tiên, trả các khung đã đọc và lỗi đó.
func readAll(r *framing.Reader) ([]frame, error) {
	var out []frame
	for {
		f, err := r.Next()
		if err != nil {
			return out, err
		}
		out = append(out, frame{Data: string(f.Data), Truncated: f.Truncated, Size: f.OriginalSize})
	}
}

func octet(msg string) string { return strconv.Itoa(len(msg)) + " " + msg }

func TestReader(t *testing.T) {
	t.Parallel()
	const a = "<86>1 2026-11-25T09:15:02Z h sshd 1 - - Failed password for root"
	const b = "<86>1 2026-11-25T09:15:03Z h sshd 1 - - Accepted password for bob"
	long := strings.Repeat("x", 100)
	tests := []struct {
		name    string
		in      string
		max     int
		want    []frame
		wantErr error
	}{
		{
			name: "octet-counting hai bản ghi",
			in:   octet(a) + octet(b),
			want: []frame{{a, false, len(a)}, {b, false, len(b)}},
		},
		{
			name: "LF hai bản ghi, dòng rỗng bị bỏ",
			in:   a + "\n\n" + b + "\n",
			want: []frame{{a, false, len(a)}, {b, false, len(b)}},
		},
		{
			name: "trộn octet-counting và LF trong một kết nối",
			in:   octet(a) + b + "\n" + octet(a),
			want: []frame{{a, false, len(a)}, {b, false, len(b)}, {a, false, len(a)}},
		},
		{
			name: "LF cuối luồng không có ký tự LF vẫn là bản ghi",
			in:   a + "\n" + b,
			want: []frame{{a, false, len(a)}, {b, false, len(b)}},
		},
		{
			name: "octet-counting chứa LF trong nội dung",
			in:   octet("<13>1 - - - - - - dòng 1\ndòng 2"),
			want: []frame{{"<13>1 - - - - - - dòng 1\ndòng 2", false, len("<13>1 - - - - - - dòng 1\ndòng 2")}},
		},
		{
			name: "octet-counting quá giới hạn bị cắt, khung sau vẫn đúng",
			in:   octet(long) + octet(a),
			max:  10,
			want: []frame{{long[:10], true, 100}, {a[:10], true, len(a)}},
		},
		{
			name: "LF quá giới hạn bị cắt, khung sau vẫn đúng",
			in:   long + "\n" + "<1>ok\n",
			max:  10,
			want: []frame{{long[:10], true, 100}, {"<1>ok", false, 5}},
		},
		{
			name: "dòng dài hơn bộ đệm bufio vẫn đủ",
			in:   "<" + strings.Repeat("y", 200<<10) + "\n",
			max:  framing.HardLimitBytes,
			want: []frame{{"<" + strings.Repeat("y", 200<<10), false, 1 + 200<<10}},
		},
		{
			name:    "MSG-LEN không theo sau bởi dấu cách",
			in:      "12x<1>abc",
			wantErr: framing.ErrFraming,
		},
		{
			name:    "MSG-LEN quá 1 MiB thì đóng kết nối",
			in:      "1048577 <1>",
			wantErr: framing.ErrFrameTooLarge,
		},
		{
			name:    "MSG-LEN tám chữ số dừng ngay ở chữ số thứ tám",
			in:      "99999999999999999999 ",
			wantErr: framing.ErrFrameTooLarge,
		},
		{
			name:    "dòng LF dài hơn 1 MiB thì đóng kết nối",
			in:      "<" + strings.Repeat("z", framing.HardLimitBytes) + "\n",
			wantErr: framing.ErrFrameTooLarge,
		},
		{
			name:    "luồng đứt giữa khung octet-counting",
			in:      "100 <1>ngắn",
			wantErr: io.ErrUnexpectedEOF,
		},
		{
			name:    "luồng đứt giữa MSG-LEN",
			in:      "12",
			wantErr: io.ErrUnexpectedEOF,
		},
		{
			name:    "luồng rỗng",
			in:      "",
			wantErr: io.EOF,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			wantErr := tt.wantErr
			if wantErr == nil {
				wantErr = io.EOF
			}
			// OneByteReader: ranh giới đọc của socket không được đổi kết quả tách khung.
			for _, src := range []io.Reader{strings.NewReader(tt.in), iotest.OneByteReader(strings.NewReader(tt.in))} {
				got, err := readAll(framing.NewReader(src, tt.max))
				if !errors.Is(err, wantErr) {
					t.Fatalf("Next() lỗi = %v, muốn %v", err, wantErr)
				}
				if diff := cmp.Diff(tt.want, got); diff != "" {
					t.Errorf("khung (-muốn +nhận):\n%s", diff)
				}
			}
		})
	}
}

func TestReader_ReadError(t *testing.T) {
	t.Parallel()
	boom := errors.New("boom")
	r := framing.NewReader(iotest.ErrReader(boom), 0)
	if _, err := r.Next(); !errors.Is(err, boom) {
		t.Errorf("Next() lỗi = %v, muốn %v", err, boom)
	}
}

// TestReader_DefaultLimit: không khai trần thì Reader dùng MaxRecordBytes, ở cả hai kiểu khung, và
// khung sau một dòng bị cắt vẫn đúng ranh giới. Trần mặc định lệch khỏi trần của cửa HTTP là cùng một
// dòng được giữ hai độ dài khác nhau tuỳ cửa vào.
func TestReader_DefaultLimit(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("x", framing.MaxRecordBytes+10)
	for name, stream := range map[string]string{"octet-counting": octet(long) + octet("<1>ok"), "LF": long + "\n<1>ok\n"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := readAll(framing.NewReader(strings.NewReader(stream), 0))
			if !errors.Is(err, io.EOF) {
				t.Fatalf("readAll: %v", err)
			}
			want := []frame{{long[:framing.MaxRecordBytes], true, len(long)}, {"<1>ok", false, 5}}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("khung (-muốn +nhận):\n%s", diff)
			}
		})
	}
}

// TestReader_ReleasesLargeBuffer: sau một dòng dài, bộ đệm lớn được nhả ngay ở lời gọi Next kế tiếp,
// trước khi nó chặn chờ byte mới. Không nhả thì mỗi kết nối từng gửi một dòng dài giữ 256 KiB cho tới
// khi đóng: nhân với 1.024 kết nối mà cửa syslog cho phép là 256 MiB.
func TestReader_ReleasesLargeBuffer(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("x", 200<<10)
	for name, stream := range map[string]string{"octet-counting": octet(long), "LF": long + "\n"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := framing.NewReader(strings.NewReader(stream), 0)
			if _, err := r.Next(); err != nil {
				t.Fatalf("Next: %v", err)
			}
			if got := r.BufferCap(); got < len(long) {
				t.Fatalf("bộ đệm giữ %d byte khi khung còn dùng, muốn ít nhất %d", got, len(long))
			}
			// Luồng đã hết nên Next trả lỗi ngay; bộ đệm phải được nhả trước bước đọc đó.
			if _, err := r.Next(); !errors.Is(err, io.EOF) {
				t.Fatalf("Next: %v, muốn EOF", err)
			}
			if got := r.BufferCap(); got > framing.KeptBuffer {
				t.Errorf("bộ đệm còn giữ %d byte, muốn không quá %d", got, framing.KeptBuffer)
			}
		})
	}
}

// FuzzReader: không panic, không trả khung dài hơn giới hạn, OriginalSize không nhỏ hơn
// Data (06-4 mục 8: fuzz chạy dài trong CI hằng đêm; `go test` chỉ chạy các hạt giống).
func FuzzReader(f *testing.F) {
	for _, s := range []string{"5 <1>ab", "<1>a\n<2>b\n", "1048577 x", "12x", "\n\n\n", "3 ab"} {
		f.Add([]byte(s), 8)
	}
	f.Fuzz(func(t *testing.T, in []byte, maxRecord int) {
		r := framing.NewReader(bytes.NewReader(in), maxRecord%2048)
		for range len(in) + 1 {
			fr, err := r.Next()
			if err != nil {
				return
			}
			if fr.OriginalSize < len(fr.Data) || fr.Truncated != (fr.OriginalSize > len(fr.Data)) {
				t.Fatalf("khung sai: len %d, OriginalSize %d, Truncated %v", len(fr.Data), fr.OriginalSize, fr.Truncated)
			}
		}
		t.Fatalf("Next không dừng sau %d lần với %d byte đầu vào", len(in)+1, len(in))
	})
}

func BenchmarkReader(b *testing.B) {
	const rec = "<86>1 2026-11-25T09:15:02.123456+07:00 acme-bastion-01 sshd 2211 sshd - Failed password for root from 5.188.1.2 port 51514 ssh2"
	for _, mode := range []struct {
		name string
		one  string
	}{
		{"octet-counting", octet(rec)},
		{"LF", rec + "\n"},
	} {
		b.Run(mode.name, func(b *testing.B) {
			in := []byte(strings.Repeat(mode.one, 1000))
			b.SetBytes(int64(len(in)))
			b.ReportAllocs()
			for b.Loop() {
				r := framing.NewReader(bytes.NewReader(in), 0)
				for {
					if _, err := r.Next(); err != nil {
						break
					}
				}
			}
		})
	}
}
