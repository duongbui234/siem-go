# 13: Test T-17 chống lộ nội dung log

**Status:** ready-for-agent
**Loại:** test
**Khu vực:** platform

**What to build:** Máy chứng minh nội dung log của tenant không lọt ra log, metric, span của chính mini-siem (F-11, KT-15).

**Blocked by:** 10

- [ ] Chạy cả đường ống `-target=all` trong một tiến trình (quy-tac-code mục 4)
- [ ] Gửi bản ghi chứa chuỗi đánh dấu ngẫu nhiên và một token giả; thu toàn bộ log mức INFO trở lên, `/metrics` và span
- [ ] Không thấy chuỗi đánh dấu hay token ở đâu; điểm hỏng: cố ý log `raw_data` ở INFO thì test đỏ
- [ ] Chạy trong CI mỗi push

## Comments

**22/12/2026, Claude (đề xuất, chờ ddevtk):** đổi `Status` thành `wontfix`. Làm lại ở [ticket 15](../../lat-cat-1/issues/15-khong-lo-noi-dung-log.md) với các đường lỗi mới.
