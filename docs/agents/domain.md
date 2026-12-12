# Tài liệu miền

Cách các skill kỹ thuật đọc tài liệu miền của repo khi khám phá mã.

## Đọc trước khi khám phá

- **`GLOSSARY.md`** ở gốc repo: thuật ngữ chuẩn, tiếng Việt.
- **`docs/adr/`**: đọc các ADR chạm vào phần sắp làm.

Repo là single-context: không có `GLOSSARY-MAP.md`, không có ADR theo từng context. Tệp nào chưa có thì cứ làm tiếp, không cần báo; `/domain-modeling` tạo chúng khi có thuật ngữ hay quyết định được chốt.

## Cấu trúc

```text
/
├── GLOSSARY.md
├── docs/adr/
│   ├── 0001-clickhouse-kho-su-kien.md
│   └── ...
└── internal/
```

## Dùng đúng từ của glossary

Khi đặt tên một khái niệm miền (tiêu đề issue, đề xuất refactor, giả thuyết, tên test), dùng đúng từ trong `GLOSSARY.md`. Không dùng các từ ở dòng _Tránh_.

Khái niệm cần dùng chưa có trong glossary là một tín hiệu: hoặc đang tự đặt ra từ mà dự án không dùng (xem lại), hoặc có khoảng trống thật (ghi lại cho `/domain-modeling`).

## Báo xung đột với ADR

Đầu ra trái với một ADR thì nói rõ, không lặng lẽ làm khác:

> _Trái ADR-0006 (bộ khớp Go cho luật tức thời), nhưng nên mở lại vì…_

Quy tắc riêng của repo:

- ADR đã Accepted không sửa nội dung; muốn đổi thì viết ADR mới "Thay thế ADR-xxxx". ADR còn Đề xuất thì sửa thẳng.
- Khi `docs/adr/` khác HLD hay bản định hướng kiến trúc, ADR thắng.
