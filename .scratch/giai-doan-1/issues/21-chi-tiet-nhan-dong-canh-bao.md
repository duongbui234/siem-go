# 21: Chi tiết cảnh báo, `reason`, nhận và đóng

**Status:** ready-for-agent
**Loại:** feature
**Khu vực:** api, alert
**Thiết kế:** mục 3.4, 3.5 của [LLD 04](../../../docs/thiet-ke/04-truy-van-canh-bao-luat.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/21-servemux-va-golden-test.md`, `http.ServeMux` có mẫu đường dẫn, golden test

**What to build:** Xem một cảnh báo thấy vì sao nó kêu; nhận và đóng nó bằng `curl`; đóng hai lần ra 200 rồi 200.

**Blocked by:** 20

**Kiểm nhanh:** `go test -race -tags integration ./internal/api/... ./internal/alert/...`

- [ ] `GET /v1/alerts/{id}` có `rule_query`, `reason` theo mẫu; `TestAPI_Golden_F08`
- [ ] `ack`, `close`: bảng mã trả lời mục 3.5; `TestAPI_CloseTwice`; hai yêu cầu đóng cùng lúc chỉ một thắng
- [ ] Thân `close` quá 8 KiB, `note` quá 4 KiB, trường lạ: 400; thêm `urn:siem:problem:conflict`
- [ ] `TestAPI_EvilStrings_T04`: giá trị chứa HTML và ký tự điều khiển ra JSON đúng, có `nosniff`
- [ ] Log không có giá trị thực thể

## Comments
