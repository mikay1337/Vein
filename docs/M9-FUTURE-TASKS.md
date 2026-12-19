# Tugas Masa Depan — Rollback TLS loader-owned (M9.6)

**Status:** Ditunda atas keputusan pemilik proyek (2026-12-19).
**Konteks:** M9.6 (TLS loader-owned, FR-14) tetap dikerjakan, tetapi **jalur
rollback/pelepasan TLS yang sudah dialokasikan loader tidak diimplementasikan
sekarang**. Dokumen ini adalah spesifikasi tugas lanjutan supaya pekerjaan
tersebut tidak hilang dan tidak diklaim selesai.

## 1. Keputusan scope saat ini

- M9.6 boleh mengimplementasikan jalur **sukses**: fabricated
  `LDR_DATA_TABLE_ENTRY` ter-link ke `PEB->Ldr`, `LdrpHandleTlsData` ter-gate,
  callback TLS dieksekusi eksplisit, dan manual TLS di-skip.
- Jalur **rollback** (DllMain FALSE / kegagalan setelah TLS dimiliki loader /
  `release_image`) **tidak** diimplementasikan pada milestone ini.
- Perilaku yang dipilih untuk sementara: kegagalan setelah TLS loader-owned
  aktif **tidak** mencoba membongkar `LDRP_TLS_ENTRY` maupun meng-unlink entry
  dari list loader. Image dan blok bantu di-leak secara sengaja (timeout
  discipline), dan error dikembalikan eksplisit dengan `MapStage::LoaderTls`
  atau stage setelahnya.
- `release_image` untuk hasil yang memakai TLS loader-owned harus menolak
  dengan error eksplisit (bukan unmap diam-diam yang meninggalkan pointer
  dangling di list loader target).

## 2. Mengapa sulit (fakta yang sudah diverifikasi)

- `LdrpHandleTlsData` **bukan** sekadar menulis `TlsIndex`: ia mengalokasikan
  `LDRP_TLS_ENTRY` dari heap ntdll, menyisipkannya ke `LdrpTlsList`, mengurus
  bitmap TLS proses, dan memperbarui blok untuk thread yang sudah ada.
  (x64 RVA `0x64070`, x86 RVA `0x36873` pada build yang di-spike.)
- Node TLS dibuat **di dalam** fungsi tersebut, jadi rollback tidak bisa
  sekadar mem-free blok yang kita alokasikan; node milik loader harus dicari
  dan dilepas dari list, termasuk clear bit bitmap TLS.
- Helper pelepasan internal (x64 RVA `0x7f8b8`, x86 RVA `0x2a0bd`) menerima
  `entry`, mengunci `LdrpTlsLock` sendiri, mencari node lewat perbandingan
  `[node+0x38] == entry` (x64) / `[node+0x20] == entry` (x86), unlink,
  clear bit, unlock, lalu `RtlFreeHeap`.
- Pemanggilan helper itu **hanya aman** bila entry kita masih ter-link dan
  layout entry cocok dengan build target. Build lain berarti RVA/layout
  berbeda → gate exact-build (TimeDateStamp + SizeOfImage + machine +
  prologue) wajib ada sebelum menyentuh helper.
- Rollback juga harus meng-unlink entry dari **tiga** list
  `PEB->Ldr` (InLoadOrder/InMemoryOrder/InInitializationOrder) di dalam target
  di bawah loader lock, lalu memastikan tidak ada thread target lain yang
  sedang menelusuri list tersebut.
- Kombinasi kegagalan (DllMain FALSE + TLS sudah dimiliki loader + timeout)
  membuat urutan operasi sangat sensitif: free lebih awal = dangling pointer
  di list target, free terlalu lambat = leak permanen.
- Host x86 → target x64 tidak bisa memvalidasi gate secara host-side (PEB dan
  ntdll target di atas ruang alamat 32-bit), sehingga jalur ini harus
  fallback manual TLS dan tidak boleh memakai rollback internal.

## 3. Rencana implementasi tugas lanjutan

1. **Gate exact-build** (dipakai bersama oleh handler dan releaser):
   - Identitas: `TimeDateStamp`, `SizeOfImage`, `Machine`, dan validasi byte
     prologue `LdrpHandleTlsData` + helper release.
   - Sumber: ntdll target di PEB (`InLoadOrder`/`InMemoryOrder` ntdll entry).
   - Host-side untuk x64→x64, x64→x86 (WOW64 class 26), x86→x86.
   - Hasil gate disimpan di hasil injeksi supaya `release_image` bisa
     memutuskan tanpa menebak.
2. **Stub target-side rollback** (dijalankan lewat `remote::RemoteExecutor`
   pada `release_image` dan pada rollback DllMain FALSE):
   - Acquire loader lock.
   - Unlink fabricated entry dari tiga list (verifikasi `Flink/Blink`
     menunjuk ke entry kita sebelum menulis, supaya tidak merusak list lain).
   - Panggil helper release ter-gate dengan `entry` dan `out = nullptr`.
   - Release loader lock.
   - Laporkan NTSTATUS ke slot host-owned.
3. **Ownership/lifetime**:
   - Blok bantu entry+nama+state slot dimiliki hasil injeksi (base/size) sampai
     unlink terverifikasi; timeout → leak terdokumentasi.
   - Penempatan blok bantu sudah dua jalur (M9.6): pada `SectionView` blok
     berada di alokasi RW terpisah, sedangkan pada `PrivateAllocation` blok
     tertanam sebagai tail halaman setelah image di alokasi yang sama
     (`remote_alloc_base + image_shift + round_up(SizeOfImage, 0x1000)`), dan
     `remote_alloc_size` sudah mencakup tail tersebut. Saat rollback
     diimplementasikan: jalur SectionView membebaskan aux terpisah sebelum
     unmap view; jalur PrivateAllocation cukup meng-unlink lalu membebaskan
     satu alokasi image+tail.
   - Tambah field `InjectionResult` (append-only) untuk base/size blok bantu
     dan status gate.
4. **`release_image`**:
   - Jika gate tersedia: jalankan stub rollback, baru unmap/free image.
   - Jika gate tidak tersedia: kembalikan `ErrorCode::Unsupported` dengan pesan
     eksplisit (jangan unmap citra yang masih terdaftar).
5. **Test**:
   - DllMain FALSE pada fixture ber-TLS → tidak ada dangling list (enumerasi
     `PEB->Ldr` tetap sehat, `LoadLibraryW` tetap jalan), status error eksplisit.
   - `release_image` pada hasil loader-owned → image hilang dan list loader
     bersih; thread baru tidak lagi mendapat blok TLS citra.
   - Timeout → leak sesuai disiplin, tidak ada crash target.
   - Cross-bitness x64→x86 dan x86→x64 (fallback) sesuai matriks.

## 4. Kriteria selesai

- Tidak ada pointer dangling di `PEB->Ldr` maupun `LdrpTlsList` setelah
  rollback/release.
- Tidak ada double-free (`0xC0000374`) saat thread/process exit setelah
  release.
- Gate build tidak cocok → fallback manual TLS / error eksplisit, tidak pernah
  memanggil RVA yang tidak terverifikasi.
- `ctest` x64 dan x86 hijau, tidak ada residu RWX, tidak ada handle leak.

## 5. Catatan risiko bila tetap ditunda

- Setiap hasil ManualMap dengan TLS loader-owned hari ini mengikat citra ke
  list loader target secara permanen; membebaskan citra akan membuat list
  target menunjuk ke memori yang sudah dilepas.
- `release_image` harus menolak hasil tersebut sampai tugas ini selesai.
- DllMain yang mengembalikan FALSE setelah TLS loader-owned aktif akan
  meninggalkan entry terdaftar (leak) dan dilaporkan sebagai kegagalan
  eksplisit, bukan rollback bersih.
