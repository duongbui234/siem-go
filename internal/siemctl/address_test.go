package siemctl_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/internal/siemctl"
)

// TestSourceAddress_Usage_T35: dùng sai lệnh khai địa chỉ (thiếu cờ, cổng lạ, địa chỉ không đọc được, dải quá rộng) là
// lỗi dùng sai, trả trước khi nối PostgreSQL: môi trường ở đây không có DSN nào.
func TestSourceAddress_Usage_T35(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		args []string
		say  string
	}{
		{name: "không có việc", args: nil, say: "usage"},
		{name: "việc lạ", args: []string{"drop", "fw"}, say: "usage"},
		{name: "list thừa đối số", args: []string{"list", "fw"}, say: "unexpected argument"},
		{name: "thiếu tên nguồn", args: []string{"add", "-channel", "tcp", "-cidr", "10.0.0.1"}, say: "source name"},
		{name: "thiếu cổng", args: []string{"add", "fw", "-cidr", "10.0.0.1"}, say: "-channel"},
		{name: "cổng lạ", args: []string{"add", "fw", "-channel", "tls", "-cidr", "10.0.0.1"}, say: "-channel"},
		{name: "thiếu địa chỉ", args: []string{"remove", "fw", "-channel", "udp"}, say: "-cidr"},
		{name: "địa chỉ hỏng", args: []string{"add", "fw", "-channel", "udp", "-cidr", "router"}, say: "bad address"},
		{name: "dải quá rộng", args: []string{"add", "fw", "-channel", "udp", "-cidr", "0.0.0.0/0"}, say: "too wide"},
		{name: "thừa đối số", args: []string{"add", "fw", "-channel", "udp", "-cidr", "10.0.0.1", "x"}, say: "unexpected"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var out, errOut bytes.Buffer
			args := append([]string{"source", "address"}, tt.args...)
			err := siemctl.Run(t.Context(), args, nil, siemctl.Stdin{}, &out, &errOut)
			if _, ok := errors.AsType[*siemctl.UsageError](err); !ok || !strings.Contains(err.Error(), tt.say) {
				t.Errorf("%v: lỗi = %v, muốn UsageError có %q", args, err, tt.say)
			}
		})
	}
}
