# Ringkasan Perbaikan Keamanan – EduTask

Dokumen ini merangkum perbaikan yang dilakukan terhadap 6 celah keamanan
yang dijabarkan di `LAPORAN_KEAMANAN.md`. Semua perbaikan sudah diuji
dengan skenario eksploitasi yang sama seperti pada laporan, dan semuanya
sekarang **berhasil diblokir**.

| # | Celah | Status | Perbaikan Utama |
|---|---|---|---|
| VULN-01 | Password plaintext & secret key lemah | ✅ Diperbaiki | Password di-hash dengan `pbkdf2:sha256` (werkzeug). Secret key acak 32-byte via `secrets.token_hex`, dibaca dari `FLASK_SECRET_KEY`. |
| VULN-02 | SQL Injection (`/login`, `/search`) | ✅ Diperbaiki | Semua query memakai parameterized query (`%s` + tuple parameter), tidak ada lagi f-string ke SQL. |
| VULN-03 | IDOR pada task & note | ✅ Diperbaiki | Semua route edit/delete/view/update menambahkan filter `AND user_id=%s`; resource milik orang lain mengembalikan 404/403. |
| VULN-04 | XSS (reflected di search, stored di bio) | ✅ Diperbaiki | Filter `\|safe` dihapus dari `search.html` dan `profile.html` sehingga Jinja2 auto-escape kembali aktif. Ditambahkan header `Content-Security-Policy`. |
| VULN-05 | Broken Access Control (`/admin`, `/api/users`) | ✅ Diperbaiki | Decorator `admin_required` memvalidasi `session["role"] == "admin"` pada `/admin`, `/admin/delete_user/<id>`, dan `/api/users`. |
| VULN-06 | Insecure Deserialization (`pickle` di `/preferences`) | ✅ Diperbaiki | `pickle` diganti `itsdangerous.URLSafeSerializer` (JSON + tanda tangan HMAC menggunakan secret key). Cookie tidak dapat dipalsukan/dimanipulasi tanpa diketahui. Nilai `theme`/`lang` divalidasi terhadap whitelist. |

## Pengerasan Tambahan (Hardening) yang Ditambahkan

- **Cookie session**: `HttpOnly`, `SameSite=Lax`, dan `Secure` (saat `FLASK_DEBUG=False`).
- **Cookie preferensi**: `HttpOnly`, `SameSite=Lax`, ditandatangani (signed), tervalidasi.
- **Header keamanan** di setiap response: `Content-Security-Policy`,
  `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`.
- **Debug mode default `False`** (sebelumnya default `True` yang berbahaya
  di produksi karena membuka Werkzeug debugger interaktif/RCE).
- **Validasi panjang & whitelist** pada input bio dan preferensi.
- Admin tidak bisa menghapus akunnya sendiri (mencegah lockout tidak sengaja).

## Catatan Migrasi

Karena format password berubah dari plaintext menjadi hash, **database
yang sudah ada (lama) harus dibuat ulang** (drop & recreate tables) agar
seed user `admin` / `student1` memakai hash baru. Untuk database yang
sudah berjalan di produksi dan menyimpan password plaintext lama, perlu
dibuat skrip migrasi satu kali yang menghash ulang seluruh password yang
ada (atau memaksa semua user melakukan reset password).

## Cara Verifikasi Cepat

1. **Login bypass SQLi**: coba `admin'--` sebagai username → sekarang
   gagal login (parameterized query).
2. **IDOR**: login sebagai `student1`, lalu akses `/tasks/edit/1` (milik
   `admin`) → menghasilkan 404.
3. **XSS**: isi bio profil dengan `<script>alert(1)</script>` → tampil
   sebagai teks biasa (ter-escape), tidak dieksekusi.
4. **Broken Access Control**: login sebagai `student1`, akses `/admin`
   atau `/api/users` → 403 Forbidden.
5. **Insecure Deserialization**: ubah/acak isi cookie `prefs` → aplikasi
   tidak crash dan tidak menjalankan kode apa pun, hanya kembali ke nilai
   default.

---
*Aplikasi ini sekarang aman dari 6 celah pada laporan audit dan siap untuk
ditinjau ulang sebagai bagian dari proses edukasi keamanan siber.*
