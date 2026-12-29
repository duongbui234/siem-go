package parsers_test

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/internal/normalize/parsers"
	"github.com/duongbui234/siem-go/internal/normalize/parsers/syslog"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// TestInput_HidesLine_T17 khoá rằng một lệnh log hay fmt vô tình nhận cả đầu vào của parser, hay phần MSG đã tách,
// không in ra nội dung dòng, kể cả ở dạng base64 mà encoding/json dùng cho []byte (TD-34).
func TestInput_HidesLine_T17(t *testing.T) {
	const canary = "mat-khau-moi-nguyen-van"
	for name, v := range map[string]any{
		"input":          parsers.Input{Payload: []byte(canary)},
		"syslog message": syslog.Message{Msg: []byte(canary)},
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			slog.New(slog.NewJSONHandler(&out, nil)).Info("x", logging.KeyRecord, v)
			slog.New(slog.NewTextHandler(&out, nil)).Info("x", logging.KeyRecord, v)
			fmt.Fprintf(&out, "%v %+v %#v %s", v, v, v, v)
			for _, leak := range []string{canary, base64.StdEncoding.EncodeToString([]byte(canary))} {
				if strings.Contains(out.String(), leak) {
					t.Errorf("output carries the line:\n%s", out.String())
				}
			}
		})
	}
}
