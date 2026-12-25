// Package recovery lo phần "mất máy thì dựng lại được" (LLD 05 mục 3.14 tới 3.16): sao lưu PostgreSQL bằng pgBackRest,
// canh WAL có rời máy đều không, phiếu khôi phục, và khôi phục thử hằng tuần.
//
// Trừ việc canh WAL, mọi thứ ở đây chạy trong siemctl trên máy chủ, không trong jobs: chúng phải điều khiển Docker, tức
// là có quyền root trên máy, và jobs không nên có.
package recovery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"
)

// stanza là tên của bản cài trong kho sao lưu; phải trùng deploy/postgres/pgbackrest.conf và archive_command.
const stanza = "siem"

// pipeGrace là thời gian chờ các tiến trình cháu buông ống dẫn sau khi chương trình đã bị giết. `docker compose` chạy dưới dạng tiến
// trình con của `docker`, và nó còn giữ ống thì Run chờ nó mãi.
const pipeGrace = 5 * time.Second

// Command chạy một chương trình bên ngoài và trả stdout. Lỗi phải nói được vì sao, và không bao giờ mang bí mật.
type Command func(ctx context.Context, name string, args ...string) ([]byte, error)

// Exec chạy name bằng os/exec, không qua shell. Lỗi mang mã thoát cùng dòng cuối nó in ra; pgBackRest nói lý do ở stdout.
//
// Đừng bao giờ đưa bí mật vào args: danh sách tiến trình của máy ai cũng đọc được. Ở đây khoá đi vào container bằng tệp.
//
// ctx huỷ thì tiến trình con bị giết. Với `docker exec` đó là lệnh docker, không phải chương trình đang chạy trong
// container: chương trình đó chạy tiếp tới khi xong. pgBackRest tự khoá, nên lần gọi sau báo "đang có người chạy" chứ
// không giẫm lên nhau.
func Exec(ctx context.Context, name string, args ...string) ([]byte, error) {
	return run(ctx, nil, name, args...)
}

// ExecEnv như Exec, với các biến môi trường env thêm vào của tiến trình này. Bí mật mà chương trình con cần thì đi đường này:
// môi trường của một tiến trình chỉ chủ nó và root đọc được, khác dòng lệnh.
func ExecEnv(env ...string) Command {
	return func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return run(ctx, env, name, args...)
	}
}

// run là thân của Exec và ExecEnv.
func run(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // G204: tên lệnh là hằng, tham số không qua shell
	cmd.Env = append(os.Environ(), env...)
	cmd.WaitDelay = pipeGrace
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if err == nil {
		return stdout.Bytes(), nil
	}
	if ctx.Err() != nil {
		return nil, fmt.Errorf("%s: %w", name, context.Cause(ctx)) // "signal: killed" không nói được vì sao
	}
	if exit, ok := errors.AsType[*exec.ExitError](err); ok {
		return nil, fmt.Errorf("%s: exit code %d: %s", name, exit.ExitCode(), lastLine(stderr.String()+"\n"+stdout.String()))
	}
	return nil, fmt.Errorf("run %s: %w", name, err)
}

// lastLine trả dòng cuối có chữ của s, tối đa 500 byte.
func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	last := strings.TrimSpace(lines[len(lines)-1])
	if len(last) > 500 {
		last = last[:500] + "…"
	}
	return last
}

// PgBackRest gọi pgbackrest trong container PostgreSQL đang chạy.
type PgBackRest struct {
	// Container là tên container, ví dụ siem-go-single-postgres-1.
	Container string
	Run       Command
}

// call chạy một lệnh pgbackrest bằng tài khoản postgres, chủ của thư mục dữ liệu.
func (p PgBackRest) call(ctx context.Context, args ...string) ([]byte, error) {
	return p.Run(ctx, "docker", slices.Concat([]string{"exec", "--user", "postgres", p.Container, "pgbackrest", "--stanza=" + stanza}, args)...)
}

// Backup làm một bản sao lưu đầy đủ, rồi trả thông tin của chính bản đó. Lần đầu thì tạo chỗ của bản cài trong kho; WAL
// chỉ bắt đầu ra được sau bước đó. Bản quá hạn được pgBackRest xoá ngay sau khi bản mới xong.
//
// Một bản đầy đủ mỗi lần, không có bản tăng dần: PostgreSQL ở đây chỉ giữ cảnh báo, nguồn và trạng thái, vài trăm MB là
// nhiều, và một bản tăng dần hỏng khi bản gốc của nó hỏng.
func (p PgBackRest) Backup(ctx context.Context) (Backup, error) {
	if _, err := p.call(ctx, "stanza-create"); err != nil {
		return Backup{}, fmt.Errorf("prepare the backup repository: %w", err)
	}
	if _, err := p.call(ctx, "--type=full", "backup"); err != nil {
		return Backup{}, fmt.Errorf("back up postgres: %w", err)
	}
	all, err := p.Info(ctx)
	if err != nil {
		return Backup{}, err
	}
	if len(all) == 0 {
		return Backup{}, errors.New("back up postgres: the repository is empty right after a backup")
	}
	last := all[len(all)-1]
	last.Count = len(all)
	return last, nil
}

// Backup là một bản sao lưu đầy đủ nằm trong kho.
type Backup struct {
	Label string    `json:"label"` // ví dụ 20261225-120301F
	Start time.Time `json:"start"`
	Stop  time.Time `json:"stop"`
	Size  int64     `json:"size"`  // cỡ của database
	Bytes int64     `json:"bytes"` // cỡ trên kho, đã nén và mã hoá
	Count int       `json:"count"` // số bản đang giữ, tính cả bản này; chỉ có ở kết quả của Backup
	// Stored là byte của mọi phiên bản trong bucket của pgBackRest, kể cả bản quá hạn mà bucket còn giữ và WAL; MaxStored là phần dành cho nó.
	// Người gọi Backup điền, 0 là chưa đo được hay không đặt.
	Stored    int64 `json:"stored_bytes,omitempty"`
	MaxStored int64 `json:"max_stored_bytes,omitempty"`
}

// Info hỏi kho sao lưu những bản đang có, cũ trước mới sau. Bản hỏng thì bị bỏ ra. Kho trống trả danh sách rỗng, không
// lỗi; kho không đọc được, hay khoá mã hoá sai, là lỗi.
func (p PgBackRest) Info(ctx context.Context) ([]Backup, error) {
	raw, err := p.call(ctx, "--output=json", "info")
	if err != nil {
		return nil, fmt.Errorf("list postgres backups: %w", err)
	}
	return parseInfo(raw)
}

// Mã trạng thái của `pgbackrest info`. Lệnh thoát 0 cả khi không nối được kho, nên phải nhìn vào đây. NoStanza là kho chưa có gì
// của bản cài này; NoBackup là có chỗ mà chưa có bản nào.
const (
	infoOK       = 0
	infoNoStanza = 1
	infoNoBackup = 2
)

// RepoError là câu trả lời "không đọc được kho sao lưu" của pgBackRest.
type RepoError struct {
	// Kind là loại lỗi mà pgBackRest tự đặt, ví dụ HostConnectError; rỗng khi nó không nói.
	Kind string
	// Text là dòng đầu của câu lỗi, chỉ gồm ký tự in được: phần còn lại có khi là byte rác, và nó sắp ra terminal (T-42).
	Text string
}

// Error nêu dòng đầu của câu lỗi.
func (e *RepoError) Error() string { return "list postgres backups: " + e.Text }

// Undecryptable cho biết lỗi có phải do khoá mã hoá sai không. aes-256-cbc không tự biết khoá sai: nó giải ra byte ngẫu nhiên, rồi
// người đọc thấy một tệp sai dạng.
func (e *RepoError) Undecryptable() bool {
	return slices.Contains([]string{"FormatError", "CryptoError", "ChecksumError", "JsonFormatError"}, e.Kind)
}

// Refused cho biết kho đối tượng từ chối khoá truy cập.
func (e *RepoError) Refused() bool { return e.Kind == "ProtocolError" }

// repoKind là tên loại lỗi đứng đầu câu, trong ngoặc vuông.
var repoKind = regexp.MustCompile(`^\[([A-Za-z]+)\] *`)

// newRepoError đọc một câu lỗi của pgBackRest.
func newRepoError(message string) *RepoError {
	e := &RepoError{}
	if m := repoKind.FindStringSubmatch(message); m != nil {
		e.Kind = m[1]
	}
	line, _, _ := strings.Cut(message, "\n")
	for _, r := range line {
		if len(e.Text) >= 200 || r < ' ' || r > '~' {
			break
		}
		e.Text += string(r)
	}
	return e
}

// parseInfo đọc JSON của `pgbackrest info`. Tách ra để thử bằng dữ liệu mẫu.
func parseInfo(raw []byte) ([]Backup, error) {
	type status struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	var stanzas []struct {
		Name   string `json:"name"`
		Status status `json:"status"`
		Repo   []struct {
			Status status `json:"status"`
		} `json:"repo"`
		Backup []struct {
			Label     string `json:"label"`
			Type      string `json:"type"`
			Error     *bool  `json:"error"`
			Timestamp struct {
				Start int64 `json:"start"`
				Stop  int64 `json:"stop"`
			} `json:"timestamp"`
			Info struct {
				Size       int64 `json:"size"`
				Repository struct {
					Size  int64 `json:"size"`
					Delta int64 `json:"delta"`
				} `json:"repository"`
			} `json:"info"`
		} `json:"backup"`
	}
	// Khoá mã hoá sai thì pgBackRest chép thứ nó giải mã ra, tức là byte ngẫu nhiên, vào câu lỗi mà không thoát ký tự, và JSON hỏng.
	// Đổi byte điều khiển thành dấu cách: ngoài chuỗi thì chúng vốn là khoảng trắng, trong chuỗi thì chúng không được có mặt.
	clean := bytes.Map(func(r rune) rune {
		if r < ' ' && r != '\n' {
			return ' '
		}
		return r
	}, raw)
	if err := json.Unmarshal(clean, &stanzas); err != nil {
		return nil, fmt.Errorf("list postgres backups: unreadable answer from pgbackrest: %w", err)
	}
	var out []Backup
	for _, s := range stanzas {
		if s.Name != stanza {
			continue
		}
		if c := s.Status.Code; c != infoOK && c != infoNoStanza && c != infoNoBackup {
			why := s.Status.Message // chỉ là "other"; lý do thật nằm ở từng kho
			for _, r := range s.Repo {
				if r.Status.Code != infoOK {
					why = r.Status.Message
				}
			}
			return nil, newRepoError(why)
		}
		for _, b := range s.Backup {
			if b.Type != "full" || b.Error != nil && *b.Error {
				continue
			}
			out = append(out, Backup{
				Label: b.Label, Start: time.Unix(b.Timestamp.Start, 0).UTC(), Stop: time.Unix(b.Timestamp.Stop, 0).UTC(),
				Size: b.Info.Size, Bytes: max(b.Info.Repository.Size, b.Info.Repository.Delta),
			})
		}
	}
	slices.SortFunc(out, func(a, b Backup) int { return a.Stop.Compare(b.Stop) })
	return out, nil
}
