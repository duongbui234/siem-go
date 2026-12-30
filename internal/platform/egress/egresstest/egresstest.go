// Package egresstest dựng đồ giả của kẻ tấn công cho các bài thử đường gọi ra ngoài (T-37). Chỉ dùng trong test.
package egresstest

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync/atomic"

	"golang.org/x/net/dns/dnsmessage"
)

// Public là địa chỉ công cộng mà Rebinding trả ở lần hỏi đầu. Không bài nào nối tới nó.
const Public = "93.184.215.14"

// Rebinding là một bộ phân giải tên của kẻ tấn công: lần hỏi địa chỉ IPv4 đầu tiên trả Public, từ lần thứ hai trả
// 127.0.0.1. Nó mô phỏng tên miền đổi địa chỉ giữa lúc được kiểm và lúc được nối (DNS rebinding), ca mà chỉ phép kiểm
// ngay trước khi nối mới chặn được.
//
// Nó nói DNS qua một net.Pipe trong bộ nhớ, nên không mở cổng nào và không đụng mạng. Mỗi lời gọi cho một bộ phân giải
// mới với bộ đếm riêng; bài nào muốn lần hỏi đầu trả Public rồi mới nối thì tự hỏi một lần trước.
func Rebinding() *net.Resolver {
	var asked atomic.Int32
	return &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		go answer(server, &asked)
		return client, nil
	}}
}

// answer đọc một câu hỏi DNS từ server, trả lời rồi đóng. asked đếm số câu hỏi kiểu A đã trả của một bộ phân giải.
// Đầu kia đóng giữa chừng hay gửi thứ không đọc được thì chỉ đóng: bộ phân giải sẽ báo lỗi cho bài thử.
func answer(server net.Conn, asked *atomic.Int32) {
	defer func() { _ = server.Close() }()
	// Kết nối không phải gói tin thì Go gửi DNS kiểu TCP: hai byte độ dài đứng trước.
	head := make([]byte, 2)
	if _, err := io.ReadFull(server, head); err != nil {
		return
	}
	raw := make([]byte, int(head[0])<<8|int(head[1]))
	if _, err := io.ReadFull(server, raw); err != nil {
		return
	}
	var m dnsmessage.Message
	if m.Unpack(raw) != nil || len(m.Questions) == 0 {
		return
	}
	q := m.Questions[0]
	m.Response, m.Additionals = true, nil
	if q.Type == dnsmessage.TypeA {
		ip := [4]byte{93, 184, 215, 14}
		if asked.Add(1) > 1 {
			ip = [4]byte{127, 0, 0, 1}
		}
		m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class}, Body: &dnsmessage.AResource{A: ip}}}
	}
	out, err := m.Pack()
	if err != nil {
		return
	}
	_, _ = server.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...)) //nolint:gosec // G115: câu trả lời vài chục byte
}
