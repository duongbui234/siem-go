# 27: `make e2e`: bốn bài đi qua cửa người dùng gọi

**Status:** done
**Loại:** test
**Khu vực:** e2e, app, ops
**Thiết kế:** mục 3.12, 9 của [LLD 04](../../../docs/thiet-ke/04-truy-van-canh-bao-luat.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/27-os-exec-va-tin-hieu.md`, `os/exec`, nhóm tiến trình, `t.Cleanup`

**What to build:** `make e2e` chạy tiến trình thật, gửi qua HTTP, đọc cảnh báo qua API, dừng từng kho. Bài thoát 1, 2, 3 xanh.

**Blocked by:** 24, 26

**Kiểm nhanh:** `make e2e`

- [x] `app.WithPostgresDial`, `app.WithClickHouseDial` cạnh `WithKafkaDial`
- [x] `TestE2E_BruteForce_F07`: đúng một cảnh báo, IP khớp đáp án
- [x] `TestE2E_ClickHouseDown_F04`, `TestE2E_PostgresDown_INV15`: mỗi push dừng 1 phút, đặt biến thì 10 phút
- [x] `TestE2E_KafkaStartsLate`: `normalizer`, `event-sink` bật trước 2 phút; `siem_dependency_up` là 0 rồi 1; không ai khởi động lại gì
- [x] Lab không dựng được thì lượt đó ghi "không chạy"; CI chạy `make e2e`, không dài thêm quá 5 phút

## Comments

25/12/2026: `make e2e` xanh trên lab, cả lượt `E2E_DOWNTIME=10m` (654 giây). Phá mã sản phẩm bốn kiểu thì bốn bài đỏ (bảng ở bài 27). Nợ mới: TD-32. CI của commit này: job `e2e` 5 phút 5 giây, chạy song song, nên cả lượt 5 phút 15 giây, bằng mức các lượt trước (4:52 tới 6:55).
