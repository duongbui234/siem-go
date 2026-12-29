//go:build integration

package e2e_test

// Lỗi mà tiến trình con tự gây, cho bài quét đầu ra (outputs_test.go): những đường lỗi mà không dữ
// liệu nào từ ngoài tạo ra được.

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/app"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/normalize/decl"
	"github.com/duongbui234/siem-go/internal/normalize/ocsf"
	"github.com/duongbui234/siem-go/internal/normalize/parsers"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

const (
	// faultEnv liệt kê, cách nhau dấu phẩy, lỗi mà tiến trình con cài vào chính nó.
	faultEnv = "E2E_FAULT"
	// faultParser: parser sshd panic ở dòng mang panicTrigger.
	faultParser = "parser"
	// faultRule: luật panicRule panic ở mỗi lần tính.
	faultRule = "rule"
	// canaryEnv là các chuỗi mồi, mà giá trị panic của luật và lệnh "leak" mang theo.
	canaryEnv = "E2E_CANARY"
	// panicTrigger là dấu trong dòng log làm parser panic.
	panicTrigger = "parser-phai-panic"
	// panicRule là mã của luật bị làm panic.
	panicRule = "bai-panic"
)

// panicParser là parser sshd thật, trừ dòng mang panicTrigger: khi đó nó panic với cả dòng trong giá
// trị panic, đúng kiểu một lỗi lập trình làm lộ nội dung log. Nhúng parsers.Parser nên tên, bản và dạng
// đầu vào giữ nguyên.
type panicParser struct{ parsers.Parser }

// shippedSSHD biên dịch parser sshd đi kèm binary, để bản panic bọc đúng thứ sản phẩm chạy. Panic khi tệp hỏng: hàm
// chạy trong tiến trình con lúc khởi động, không có testing.T để báo.
func shippedSSHD() parsers.Parser {
	src, err := content.Parsers.ReadFile("parsers/sshd.yaml")
	if err != nil {
		panic(err)
	}
	p, err := decl.Compile(src)
	if err != nil {
		panic(err)
	}
	return p
}

// Parse thoả parsers.Parser.
func (p panicParser) Parse(ctx context.Context, in parsers.Input) (ocsf.Event, error) {
	if bytes.Contains(in.Payload, []byte(panicTrigger)) {
		panic("parser bug on " + string(in.Payload))
	}
	return p.Parser.Parse(ctx, in) //nolint:wrapcheck // chuyển nguyên lỗi để Normalizer phân loại như thật
}

// panicEvaluator là bộ tính thật, trừ luật panicRule: nó panic với các chuỗi mồi trong giá trị panic.
type panicEvaluator struct{ detect.Evaluator }

// Evaluate thoả detect.Evaluator; gọi đồng thời được như bộ tính bọc bên trong.
func (e panicEvaluator) Evaluate(ctx context.Context, r detect.Rule, mark, now time.Time) (detect.Result, error) {
	if r.ID == panicRule {
		panic("rule bug with " + os.Getenv(canaryEnv))
	}
	return e.Evaluator.Evaluate(ctx, r, mark, now) //nolint:wrapcheck // vòng lập lịch phân loại lỗi gốc
}

// faultOptions đổi faultEnv thành tuỳ chọn của app.Run; rỗng khi không đặt.
func faultOptions() []app.Option {
	var opts []app.Option
	for fault := range strings.SplitSeq(os.Getenv(faultEnv), ",") {
		switch fault {
		case faultParser:
			opts = append(opts, app.WithParser(panicParser{Parser: shippedSSHD()}))
		case faultRule:
			opts = append(opts, app.WithRuleEvaluator(func(e detect.Evaluator) detect.Evaluator { return panicEvaluator{e} }))
		}
	}
	return opts
}

// leak cố ý ghi các chuỗi mồi ra stdout, một lần dạng chữ và một lần dạng []byte (slog viết thành
// base64): ca đối chứng chứng minh bộ quét đọc đúng nơi và nhận ra cả hai dạng.
func leak(ctx context.Context) {
	v := os.Getenv(canaryEnv)
	slog.New(slog.NewJSONHandler(os.Stdout, nil)).InfoContext(ctx, "deliberate leak for the scanner",
		logging.KeyReason, v, logging.KeyContent, []byte(v))
}
