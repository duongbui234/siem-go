# 01: `loggen` gửi syslog TLS

**Status:** done
**Loại:** feat
**Khu vực:** ingest

**What to build:** `loggen` gửi bản ghi syslog qua TLS có chứng chỉ client, khung octet-counting (RFC 5425), tới một địa chỉ cho trước, để mọi test và E2E của Phase 1 có nguồn log thật thay vì chỉ in ra màn hình.

**Blocked by:** None (can start immediately)

- [x] Cờ `-addr`, `-tls-cert`, `-tls-key`, `-tls-ca`; thiếu một trong ba tệp TLS khi có `-addr` thì dừng với lỗi rõ trước khi gửi
- [x] Gửi được tới `openssl s_server -Verify` dùng CA lab (`make lab-certs`); máy chủ thấy đúng chứng chỉ client và đúng khung octet-counting
- [x] Cùng seed thì chuỗi bản ghi và ground truth (`-truth`) giống hệt khi ghi ra tệp hay gửi qua mạng
- [x] Mất kết nối giữa chừng: báo lỗi và thoát mã khác 0, không treo; mọi thao tác chặn select cùng `ctx.Done()`
- [x] Test tích hợp với máy chủ TLS trong test (chứng chỉ sinh trong test); điểm hỏng: CA lạ thì bắt tay thất bại
- [x] TD-02 vẫn nợ: tenant còn nằm trong STRUCTURED-DATA; ghi rõ trong doc comment rằng gateway không dùng giá trị đó

## Comments

**13/12/2026 (Claude):** làm xong, chờ ddevtk duyệt.

Mã:

- `internal/loggen/stream.go`: `Stream` (chuyển từ `writeAll` của `cmd/loggen`) ghi bản ghi và ground truth với `FramingLF` (tệp, stdout) hoặc `FramingOctetCounting` (mạng). Tệp và mạng đi chung một đường, chỉ khác khung.
- `internal/loggen/tlsconn.go`: `TLSFiles.Load` đọc ba tệp PEM, TLS ≥ 1.2. `Dial` dùng `DialContext` và `HandshakeContext`. `Conn` canh ba cách hỏng:
  - Goroutine đọc: máy chủ syslog không bao giờ gửi dữ liệu, nên EOF hay cảnh báo TLS nghĩa là đã mất kết nối.
  - Mỗi lần ghi có hạn `-write-timeout` (mặc định 30 s).
  - `context.AfterFunc` cắt ngay lần ghi đang chặn khi Ctrl+C.
  - `Close` gửi close_notify rồi chờ máy chủ đóng (EOF), để biết bản ghi cuối đã tới.
- `cmd/loggen`: thêm cờ `-addr`, `-tls-cert`, `-tls-key`, `-tls-ca`, `-write-timeout`. `checkDestFlags` chạy trước khi đọc tệp hay mở kết nối. Lỗi khi ghi hay khi `Close` cho mã thoát 1.
- TD-02: doc comment của gói `main` và của `RFC5424` ghi rằng gateway không dùng tenant trong SD. Gửi nhiều tenant qua một chứng chỉ thì log WARN.

Bằng chứng:

- `make check` xanh. Ticket không có test cần lab: máy chủ TLS trong test chạy trên localhost, chứng chỉ sinh bằng `crypto/x509`, nên test không mang tag `integration` và chạy ngay trong `make test`.
- `TestDial_GuiOctetCountingVoiChungChiClient`: máy chủ thấy CN `acme web01`. Khung đúng, kể cả MSG có `\n`.
- `TestDial_CALaThiBatTayThatBai_T01` có hai ca: client do CA lạ ký, và client không tin CA của máy chủ.
- `TestConn_MatKetNoiGiuaChung` có hai ca: máy chủ đóng, máy chủ ngừng đọc. `TestConn_HuyCtxNhaLanGhiDangChan` dùng hạn ghi 1 giờ, nên chỉ `ctx` mới cứu được.
- `TestStream_CungSeedTepVaMangGiongHet`: chạy trong `synctest`, seed 42, kịch bản `ssh-bruteforce`, qua TLS trên `net.Pipe`. 500+ bản ghi và ground truth giống hệt bản ghi ra tệp.
- Test đã bắt được ba lỗi thật:
  - Hết `-duration` đúng 10 s thì tick và timeout trùng nhau, nên bản ghi cuối có hay không là ngẫu nhiên. Test dùng 10 s + 5 ms.
  - Với TLS 1.3, lần gửi ngắn bằng chứng chỉ lạ "thành công" rồi mới nhận "bad certificate" (đỏ 1/4 lần chạy). Sửa bằng `Close` chờ máy chủ đóng: nhận cảnh báo TLS thì trả lỗi.
  - `tls.Conn.Close` tự chờ 5 s sau lần ghi hỏng. Sửa bằng cách đóng socket thẳng.
- Thử phá mã để kiểm test:
  - Bỏ `AfterFunc`: test huỷ ctx đỏ ("quá 10 giây… bị treo").
  - Bỏ lỗi "connection rejected" trong `Close`: test CA lạ đỏ 14/20 lần.
- Thử tay với `openssl s_server -Verify 1 -verify_return_error`, CA và chứng chỉ của `make lab-certs`:
  - Chứng chỉ acme-web01: s_server in `subject=O = mini-siem lab, CN = acme web01`. Tách được 62 khung octet-counting, không dư byte, khớp `total=62` của loggen. loggen thoát 0 sau 3,0 s.
  - Chứng chỉ do CA lạ ký: s_server báo `peer did not return a certificate`, loggen in `connection lost: remote error: tls: certificate required` và thoát 1.
  - Thiếu tệp: `-addr requires -tls-key, -tls-ca`, thoát 1 trước khi kết nối.

Ghi chú cho ddevtk:

- Không có LLD riêng cho `loggen`: đây là công cụ test, kế hoạch triển khai việc 1.1 không đòi. Không chạm hợp đồng, không có nợ mới. Không chạm biên tin cậy của sản phẩm nên không sửa mô hình đe doạ.
- Ctrl+C khi đang gửi qua mạng thoát mã 1 (`send aborted`), vì phần còn trong bộ đệm có thể chưa tới. Ghi ra tệp thì vẫn thoát 0 như cũ.
- Cùng seed chỉ cho cùng chuỗi bản ghi khi đồng hồ giống nhau (synctest). Chạy với đồng hồ thật thì nhịp tick lệch, nên chuỗi lệch theo, dù ghi ra tệp hay gửi qua mạng; với nhiều tenant thì thứ tự xen kẽ giữa các tenant cũng lệch. Điều này có từ trước ticket. E2E (ticket 10) nên đối chiếu theo ground truth hoặc theo số cảnh báo, không theo từng byte.
