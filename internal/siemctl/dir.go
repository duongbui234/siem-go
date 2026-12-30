package siemctl

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/duongbui234/siem-go/internal/installer"
)

// `siemctl -dir <thư mục cài> <lệnh>`: chạy lệnh trên đúng bản cài đó (LLD 13 mục 3.8), thay cho
// deploy/single/siemctl.sh. Hầu hết lệnh chạy trong container của bản cài, nơi có địa chỉ và mật khẩu; sao lưu, phiếu
// và khôi phục thử chạy thẳng trên máy chủ vì chúng điều khiển Docker và cầm khoá đọc bản lưu.

// containerConfig là siem.yaml ở chỗ container thấy.
const containerConfig = "/etc/siem-go/siem.yaml"

// runInDir chia lệnh args sang đường máy chủ hay đường container của bản cài ở dir.
func runInDir(ctx context.Context, dir string, args, env []string, in Stdin, out, errOut io.Writer) error {
	if len(args) == 0 {
		return &UsageError{Err: errors.New(usage)}
	}
	first, rest := args[0], args[1:] //nolint:gosec // G602: len(args) == 0 đã trả về ở trên
	second, tail := "", rest
	if len(rest) > 0 {
		second, tail = rest[0], rest[1:]
	}
	switch {
	case first == "upgrade" || first == "compose" || first == "install" && second != "timezone",
		// doctor khám từ máy chủ; riêng -inside là nửa chạy trong container.
		first == "doctor" && !slices.Contains(rest, "-inside"):
		return Run(ctx, slices.Concat([]string{first, "-dir", dir}, rest), env, in, out, errOut)
	case first == "backup" && second == "keygen":
		return Run(ctx, args, env, in, out, errOut)
	case first == "backup" && (second == "run" || second == "kit"), first == "restore" && second != "":
		config, host, err := installer.HostEnvironment(dir, env)
		if err != nil {
			return err
		}
		// -config đứng ngay sau lệnh con; người gõ tự nêu một cái khác thì cái sau thắng.
		return Run(ctx, slices.Concat([]string{first, second, "-config", config}, tail), host, in, out, errOut)
	}
	call, err := containerCall(args, os.ReadFile)
	if err != nil {
		return err
	}
	stdin := in.Reader
	compose := []string{"--progress", "quiet", "run", "--rm"}
	if call.input != nil {
		stdin = bytes.NewReader(call.input)
		compose = append(compose, "-T")
	}
	compose = slices.Concat(compose, []string{"siemctl"}, call.args)
	return installer.Passthrough(ctx, dir, compose, env, installer.CLI{Env: env}, stdin, out, errOut)
}

// inContainer là một lệnh chạy trong container: đối số, và nội dung đưa qua stdin khi lệnh đọc tệp của máy chủ.
type inContainer struct {
	args  []string
	input []byte // nil: nối thẳng stdin của người gõ
}

// containerCall thêm -config cho những lệnh đọc cấu hình, và đưa tệp của máy chủ vào qua stdin: container không thấy
// chúng. read là os.ReadFile, tách ra để thử được.
func containerCall(args []string, read func(string) ([]byte, error)) (inContainer, error) {
	words := func(n int) string { return strings.Join(args[:min(n, len(args))], " ") }
	withConfig := func(n int) []string {
		n = min(n, len(args))
		return slices.Concat(args[:n], []string{"-config", containerConfig}, args[n:])
	}
	switch two := words(2); {
	case two == "archive status", two == "archive verify", two == "retention show", two == "source health",
		two == "audit verify", two == "audit restored":
		return inContainer{args: withConfig(2)}, nil
	case two == "smoke setup", two == "smoke status":
		return inContainer{args: args}, nil
	case args[0] == "smoke", args[0] == "query", args[0] == "doctor":
		return inContainer{args: withConfig(1)}, nil
	case two == "content update":
		return inContainer{args: withConfig(3)}, nil
	case (two == "parser add" || two == "parser update" || two == "parser test") &&
		(len(args) == 3 || len(args) == 4) && args[2] != "-":
		return parserFiles(args, read)
	case two == "lookup load" && len(args) >= 4 && args[3] != "-":
		data, err := read(args[3])
		if err != nil {
			return inContainer{}, fmt.Errorf("read the table file: %w", err)
		}
		return inContainer{args: slices.Concat(args[:3], []string{"-"}, args[4:]), input: data}, nil
	}
	return inContainer{args: args}, nil
}

// parserFiles ghép tệp parser và tệp mẫu thành một luồng ngăn bằng byte NUL. Không nêu tệp mẫu thì lấy tệp cùng tên
// đuôi .ndjson, nếu có.
func parserFiles(args []string, read func(string) ([]byte, error)) (inContainer, error) {
	definition, err := read(args[2])
	if err != nil {
		return inContainer{}, fmt.Errorf("read the parser: %w", err)
	}
	samplesPath, named := strings.TrimSuffix(args[2], filepath.Ext(args[2]))+".ndjson", false
	if len(args) == 4 {
		samplesPath, named = args[3], true
	}
	samples, err := read(samplesPath)
	if err != nil && (named || !errors.Is(err, fs.ErrNotExist)) {
		return inContainer{}, fmt.Errorf("read the samples: %w", err)
	}
	input := slices.Concat(definition, []byte{0}, samples)
	return inContainer{args: args[:2], input: input}, nil
}
