-- Phần của cả cụm PostgreSQL (ADR-0010, LLD 06-13 mục 4.2): role và schema. Chạy bằng tài khoản
-- quản trị (TD-11), không có phiên bản, mỗi lần `siemctl migrate up` chạy lại; mọi lệnh chạy lại được.
-- Mật khẩu của role dịch vụ đặt riêng bằng ALTER ROLE từ siemctl, không nằm ở đây.

-- Role tạo trong khối DO bắt duplicate_object: CREATE ROLE không có IF NOT EXISTS, và kiểm trước
-- rồi tạo vẫn đua khi hai lệnh chạy cùng lúc (test song song trên database khác nhau).
DO $$
BEGIN
    -- siem_migrate sở hữu schema và mọi bảng; không đăng nhập, người chạy migration SET ROLE vào nó.
    BEGIN CREATE ROLE siem_migrate NOLOGIN;
    EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END;
    BEGIN CREATE ROLE svc_detection LOGIN;
    EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END;
    BEGIN CREATE ROLE svc_alertcase LOGIN;
    EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END;
END
$$;

-- Schema thuộc siem_migrate để migration (chạy dưới role đó) tạo được bảng và
-- ALTER DEFAULT PRIVILEGES áp cho bảng nó tạo. PUBLIC không có quyền gì trên schema mới.
CREATE SCHEMA IF NOT EXISTS detection AUTHORIZATION siem_migrate;
CREATE SCHEMA IF NOT EXISTS alertcase AUTHORIZATION siem_migrate;
