# 27: `make e2e`: bốn bài đi qua cửa người dùng gọi

**Status:** ready-for-agent
**Loại:** test
**Khu vực:** e2e, app, ops
**Thiết kế:** mục 3.12, 9 của [LLD 04](../../../docs/thiet-ke/04-truy-van-canh-bao-luat.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/27-os-exec-va-tin-hieu.md`, `os/exec`, nhóm tiến trình, `t.Cleanup`

**What to build:** `make e2e` chạy tiến trình thật, gửi qua HTTP, đọc cảnh báo qua API, dừng từng kho. Bài thoát 1, 2, 3 xanh.

**Blocked by:** 24, 26

**Kiểm nhanh:** `make e2e`

- [ ] `app.WithPostgresDial`, `app.WithClickHouseDial` cạnh `WithKafkaDial`
- [ ] `TestE2E_BruteForce_F07`: đúng một cảnh báo, IP khớp đáp án
- [ ] `TestE2E_ClickHouseDown_F04`, `TestE2E_PostgresDown_INV15`: mỗi push dừng 1 phút, đặt biến thì 10 phút
- [ ] `TestE2E_KafkaStartsLate`: `normalizer`, `event-sink` bật trước 2 phút; `siem_dependency_up` là 0 rồi 1; không ai khởi động lại gì
- [ ] Lab không dựng được thì lượt đó ghi "không chạy"; CI chạy `make e2e`, không dài thêm quá 5 phút

## Comments
