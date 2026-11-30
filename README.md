# Thuật toán DES & AES-128 bằng C thuần (CBC & CTR)

Cài đặt hoàn chỉnh hai thuật toán mã hóa khối đối xứng **DES** và **AES-128** bằng **C thuần** (`-std=c99`, chỉ sử dụng `<stdio.h>` và `<stdint.h>`), hỗ trợ:
- In giá trị kiểm định đầu ra cho từng trạng thái (Key Schedule & từng vòng mã hóa/giải mã) của **DES** và **AES-128**.
- Mã hóa & giải mã chuỗi văn bản có chiều dài bất kỳ (đệm **PKCS#7** cho CBC, xử lý trực tiếp theo luồng cho CTR).
- Hai chế độ **CBC** và **CTR** với các hàm mã hóa và giải mã độc lập cho từng thuật toán.

## Cấu trúc thư mục
```
├── Makefile
├── include/
│   ├── common.h      # Tiện ích byte/hex, PKCS#7 padding
│   ├── des.h         # API DES lõi
│   ├── aes128.h      # API AES-128 lõi
│   └── modes.h       # API CBC & CTR độc lập cho DES và AES-128
├── src/
│   ├── common.c
│   ├── des.c
│   ├── aes128.c
│   ├── modes.c
│   └── main.c        # In kiểm định trạng thái + demo chuỗi bất kỳ
├── tests/
│   └── test_vectors.c # Kiểm thử FIPS 46-3, FIPS 197, và CBC/CTR đa độ dài
└── results/
    └── run_output.txt # Kết quả chạy thực tế
```

## Biên dịch & Chạy

```bash
# Chạy kiểm thử tự động (FIPS 46-3, FIPS 197, CBC/CTR độ dài 0..100 byte)
make test

# Biên dịch và chạy chương trình chính
make run

# Hoặc truyền chuỗi văn bản bất kỳ qua tham số dòng lệnh
./des_aes_demo "Chuoi van ban bat ky can ma hoa"
```
