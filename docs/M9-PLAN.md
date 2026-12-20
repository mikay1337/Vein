# Rencana M9 — Fitur ManualMap tambahan (FR-14)

**Status:** SELESAI (M9.0–M9.8 terimplementasi; rollback TLS loader-owned
ditunda ke `docs/M9-FUTURE-TASKS.md`).
**Baseline:** `dev` @ `bf3c953` (M7 selesai; M8 ditunda di
`wip/m8-execution-methods`, lihat `docs/M8-NOTES.md`).
**Tanggal:** 2026-12-19

## 0. Baseline & guardrail

- Baseline sudah diverifikasi ulang setelah rebuild penuh:
  `ctest --test-dir out/x64 -C Release` → 6/6, `out/x86` → 6/6.
  Catatan: artefak `out/` bisa tertinggal dari branch WIP M8; selalu rebuild
  sebelum menjalankan test setelah pindah branch.
- Tidak ada perubahan API publik M9 yang dimulai sebelum keputusan di §2
  disetujui.
- Prinsip tetap: tidak menebak alamat/RVA ntdll internal; semua akses
  undocumented harus di-gate identitas build target (TimeDateStamp +
  SizeOfImage + machine + validasi prologue) dengan fallback/error eksplisit.
  Sejak M9.7, RVA internal diresolusi dari PDB target
  (`vein::loadedr::resolve_ntdll_tls_symbols`, lihat §4.5) alih-alih hanya
  dari tabel exact-build; gate identitas build + prologue tetap wajib.
- Disiplin timeout/lifetime M3/M7 wajib diperluas ke semua resource baru
  (view section, prefix shift, loader entry/name, TLS entry) — timeout tidak
  boleh free apa pun yang mungkin masih direferensikan thread target.
- `MapStage` lama 0–9 tidak boleh berubah nilai. Stage baru ditambahkan di
  belakang (append-only).
- Tidak ada residu `PAGE_EXECUTE_READWRITE` setelah injeksi selesai; transisi
  staging hanya boleh `RW`/`RWX` sementara sebelum proteksi final.

## 1. Lingkup FR-14

| # | Fitur | Target | Acceptance utama |
|---|---|---|---|
| 1 | Section mapping | Map image via `NtCreateSection`/`NtMapViewOfSection` (file-backed), fallback copy untuk image memory | View target bertipe `MEM_MAPPED`; fixture tetap fungsional |
| 2 | Loader lock | Pegang loader lock target selama Imports/TLS/DllMain, lepas di semua jalur return | Tidak ada deadlock setelah sukses/gagal |
| 3 | Shift image | Citra ditempatkan di `alloc_base + shift`; relokasi terhadap base tergeser | Pointer/global/DllMain memakai base tergeser; release benar |
| 4 | Clean data directories | Nolkan entri data directory aman setelah Protect/DllMain tanpa merusak IAT/export/exception | Entri terpilih nol; IAT/export/exception tetap jalan |
| 5 | TLS loader-owned | Entry ter-link ke loader list + `LdrpTlsList`, `LdrpHandleTlsData` ter-gate, callback eksplisit | Thread baru setelah injeksi mendapat blok TLS template |
| 6 | SEH x86 | Dukungan SEH frame-based/validasi handler x86 | Fixture `__try/__except` tertangani benar di target x86 |

Base relocation, imports/delay-imports, security cookie, dan exception x64
(`RtlAddFunctionTable`) sudah ada di M4 dan hanya diadaptasi bila terdampak.

## 2. Keputusan API/opsi yang perlu disepakati sebelum coding

Rekomendasi awal (bisa diubah sebelum implementasi dimulai):

1. **Shift image** — tambah `Options::image_shift` (`std::uint32_t`, byte,
   default `0` = nonaktif). Nilai dibulatkan ke atas ke allocation
   granularity (`0x10000`) agar konsisten lintas jalur; batasi maksimum
   (mis. 16 MiB) dan tolak overflow dengan `InvalidArgument`.
   `Options::flags` tetap reserved seperti sekarang.
2. **Semantik hasil & release section view** — mapped view tidak bisa
   dibebaskan dengan `VirtualFree`/`NtFreeVirtualMemory`; perlu
   `NtUnmapViewOfSection`. Usul:
   - tambah field `InjectionResult::remote_alloc_kind` (append-only:
     `PrivateAllocation` / `SectionView`), dan
   - tambah helper publik `vein::release_image(Process&, const InjectionResult&)`
     yang memilih `NtUnmapViewOfSection` vs `RemoteMemory::free`.
   - `remote_alloc_base` = base alokasi/view yang harus di-release;
     `image_base_or_module` = base citra (bisa `remote_alloc_base + shift`
     pada jalur shift). Caller lama yang memakai `VirtualFree` tetap berlaku
     hanya untuk alokasi private (`shift == 0`, fallback copy).
3. **Default fitur** — usul:
   - Section mapping: default untuk `Image::load_file`; fallback transparan
     ke allocate+copy bila image dari memory atau section mapping gagal/tidak
     didukung (mis. kombinasi cross-bitness tertentu). Test membedakan
     `VirtualQuery.Type`.
   - Loader lock, clean data directories, SEH x86: aktif default (tanpa opsi
     baru); dokumentasikan daftar direktori yang dibersihkan.
   - TLS loader-owned: coba dipakai bila ntdll target cocok dengan tabel
     build exact yang terverifikasi; build tak dikenal → fallback manual TLS
     (status/kegagalan tahap `Tls` tetap eksplisit).
4. **Stage baru (append-only)** — usul nama nilai baru:
   `SectionMap = 10`, `LoaderLock = 11`, `LoaderTls = 12`, `Cleanup = 13`.
   Nilai numerik lama 1–9 tidak berubah; angka baru adalah identitas label,
   bukan urutan numerik pipeline. (Bila tidak diperlukan, sub-tahap dapat
   melapor ke stage induk `Map`/`Tls`; diputuskan saat implementasi.)

## 3. Kondisi kode saat ini (titik sentuh)

- `src/injection_host.cpp::inject_manual_map` — host melakukan:
  `NtAllocateVirtualMemory` RWX `SizeOfImage` → susun buffer mapped lokal →
  `prepare_mapped_image` (relokasi, cookie, normalisasi delay-import/TLS) →
  tulis seluruh buffer remote → siapkan `ManualMapRequest` + result slot →
  jalankan stub via `remote::RemoteExecutor` → baca BOOL DllMain → host
  `NtProtectVirtualMemory` per section + header RO. Timeout me-leak image +
  result slot; gagal non-timeout free image/slot.
- `include/vein/codegen/manual_map_modules.hpp::ManualMapModule` — dua
  emitter terpisah x64/x86. x64: Imports walk, Exception
  (`RtlAddFunctionTable`), TLS manual (HeapAlloc template + slot thread saat
  ini + callback + cleanup slot/HeapFree), DllMain, epilogue. x86: sama
  tetapi Exception no-op dan TLS manual. Belum ada loader lock, belum ada
  loader-owned TLS, belum ada penanganan SEH x86.
- `include/vein/codegen/manual_map_types.hpp::ManualMapRequest<Traits>` —
  layout request; static_assert offset x64/x86 ada. Field baru wajib update
  static_assert kedua arch.
- `include/vein/codegen/api_modules.hpp` — modul resolver PEB/export,
  `GetProcAddressModule`, `LoadLibraryModule`, dll. `FindExport` sadar
  forwarder; resolver target sudah dipakai untuk API kernel32/ntdll.
- `include/vein/codegen/traits.hpp` — offset TEB/PEB/LDR; untuk fabricated
  loader entry perlu offset list head tiga list + field entry (DllBase,
  EntryPoint, SizeOfImage, FullDllName, BaseDllName, Flags) x64/x86; wajib
  verifikasi live dan static_assert.
- `include/vein/nt/ntdll.hpp` + `src/nt/ntdll.cpp` — belum ada binding
  `NtCreateSection`, `NtMapViewOfSection`, `NtUnmapViewOfSection`.
- `include/vein/process/memory.hpp` — hanya allocate/write/read/protect/free;
  perlu helper operasi view (atau method baru di `RemoteMemory`).
- `include/vein/core/result.hpp`, `options.hpp`, `vein/vein.hpp` —
  `MapStage`, `Options`, `InjectionResult`, helper release (lihat §2).
- `tests/manual_map_test.cpp` + `tests/fixtures/fixture_dll.cpp` — fixture
  sudah punya import, reloc, TLS callback, `__declspec(thread)`, GS cookie;
  `manual_map_test` punya case `ll/mm/mmf/facade/cross/loader`. Fixture baru
  M9 perlu export SEH x86 dan pengecekan TLS lintas thread.
- PRD §4.14 menyebut urutan pipeline `... → Protect → DllMain`, sedangkan
  implementasi M4 saat ini menjalankan Protect host-side setelah stub
  (`DllMain` sudah jalan dengan halaman staging). Perlu diputuskan apakah M9
  mempertahankan perilaku ini atau memindahkan proteksi sebelum DllMain
  (mempengaruhi clean directories dan staging).

## 4. Desain per fitur

### 4.1 Section mapping

- Tambah binding ntdll host untuk `NtCreateSection`, `NtMapViewOfSection`,
  `NtUnmapViewOfSection` (typedef `__stdcall` + host-width agar aman x86).
- Alur host untuk `Image::load_file`:
  1. `CreateFileW` (GENERIC_READ | SYNCHRONIZE, share read) atau handle file
     dari path image.
  2. `NtCreateSection` dengan `SEC_IMAGE` + proteksi/akses yang ditentukan
     spike (kandidat: `PAGE_READONLY`/`PAGE_EXECUTE_READWRITE`, desired
     access view write agar staging bisa dipatch). Validasi/buka file gagal →
     fallback copy atau error `Map` sesuai keputusan §2.
  3. `NtMapViewOfSection(section_handle, process.handle(), &base, ...)`
     dengan `ZeroBits`/low-address policy (`requires_low_addresses()`),
     validasi base < 4 GiB; retry alamat rendah seperti `allocate_low`.
     Tutup handle file/section setelah view terpasang.
  4. Patch citra remote secara RMW: refactor `prepare_mapped_image` menjadi
     langkah-langkah (`apply_relocations`, cookie, delay-import
     normalization, TLS normalization) dengan abstraksi sumber data (file
     image) dan sink tulis (buffer lokal untuk fallback copy, `RemoteMemory`
     untuk section view). Hindari menulis ulang seluruh `SizeOfImage` pada
     jalur view.
  5. Fallback allocate (`NtAllocateVirtualMemory`) + copy seluruh buffer bila
     image tidak file-backed atau section mapping tidak tersedia/gagal.
- `ManualMapRequest` mencatat base citra, total ukuran, dan mode (view/copy)
  seperlunya; host menyimpan `remote_alloc_kind` untuk release.
- Release/failure: view → `NtUnmapViewOfSection`; alokasi → `NtFreeVirtualMemory`.
  Timeout → jangan unmap/free (region disengaja di-leak).
- Risiko spike: `x86 host → x64 target` — wrapper WOW64 `NtMapViewOfSection`
  menulis pointer 64-bit untuk `BaseAddress`; pastikan buffer/penanganannya
  benar dan base tetap < 4 GiB, atau fallback copy untuk kombinasi ini.
  Verifikasi juga apakah view `SEC_IMAGE` bisa ditulis/dipatch selama staging
  dan apakah `NtProtectVirtualMemory` final berhasil.
- Test: `VirtualQuery` target `Type == MEM_MAPPED` untuk file-backed; image
  `from_memory` memakai fallback copy; fixture export/import/DllMain/TLS
  tetap sama; `release_image` membebaskan view tanpa handle/memory leak;
  hardening stress tanpa residu RWX.

### 4.2 Shift image

- Opsi `Options::image_shift` (§2). Alokasi total = `shift + SizeOfImage`;
  citra (header + sections) ditempatkan di `image_base = alloc_base + shift`;
  semua RVA tetap relatif terhadap `image_base`; delta relokasi =
  `image_base - preferred_base`; cookie/TLS/delay-import dinormalisasi
  terhadap `image_base`; section protect dihitung dari `image_base`.
- Area prefix/suffix di luar citra wajib `PAGE_NOACCESS` (atau proteksi
  non-executable yang sesuai) setelah selesai — tidak boleh menyisakan RWX.
- Rollback/free memakai `alloc_base` (bukan image base); timeout me-leak
  seluruh alokasi. `InjectionResult.image_base_or_module` = image base,
  `remote_alloc_base` = alloc base, `remote_alloc_size` = total.
- Interaksi dengan section mapping: `NtMapViewOfSection` memetakan view mulai
  dari base view (granularity 64 KiB) dan tidak bisa menyisipkan prefix di
  dalam alokasi yang sama. Rekomendasi: bila `image_shift != 0`, gunakan
  jalur allocate+copy agar semantik `alloc_base + shift` persis; section
  mapping dipakai saat `image_shift == 0`. Alternatif (jika harus kombinasi):
  section view diminta di `candidate + shift` sebagai bias alamat (tanpa
  prefix) — keputusan perlu diambil saat spike.
- Test: shift 64 KiB/128 KiB; verifikasi `image_base == remote_alloc_base + shift`;
  `self_addr_value()`/pointer global di fixture menunjuk image base tergeser;
  magic/import/TLS/exception tetap bekerja; prefix/suffix bukan RWX;
  `release_image` memakai `remote_alloc_base`.

### 4.3 Loader lock

- In-target resolve export ntdll `LdrLockLoaderLock` dan
  `LdrUnlockLoaderLock` lewat resolver PEB/export (bukan alamat internal).
  Signature: `LdrLockLoaderLock(ULONG Flags, ULONG* Disposition, ULONG_PTR* Cookie)`
  dan `LdrUnlockLoaderLock(ULONG Flags, ULONG_PTR Cookie)` (contoh flag 0).
- Acquire sekali sebelum tahap Imports (atau sebelum bagian yang menyentuh
  loader state) dan release setelah DllMain selesai; simpan cookie di local
  frame/request. Wajib release di setiap jalur gagal (`fail_with`) sebelum
  return, dan jangan unlock dua kali. Panggilan nested seperti `LoadLibraryW`
  dari imports diharapkan rekursif/compatible dengan loader lock — verifikasi
  spike/implementasi.
- DllMain dijalankan saat lock dipegang (sesuai perilaku loader normal).
- Timeout saat lock dipegang: thread target masih memiliki lock; host tidak
  boleh melepas paksa. Dokumentasikan sebagai risiko timeout (stub/region
  di-leak seperti disiplin M3/M7).
- Test: setelah injeksi sukses dan gagal (DllMain FALSE), panggil
  `LoadLibraryW`/`GetModuleHandleW` dari test tanpa hang (bukti lock lepas);
  fixture DllMain bisa memeriksa/mencatat status lock jika diperlukan.

### 4.4 Clean data directories

- Dijalankan setelah DllMain sukses dan setelah Protect final (PRD §4.14),
  lewat host: buat halaman header sementara writable (`NtProtectVirtualMemory`,
  bukan RWX), nolkan pasangan `(VirtualAddress, Size)` pada entri
  `DataDirectory` terpilih di Optional Header citra mapped, lalu kembalikan
  header ke `PAGE_READONLY`. Tabel IAT/export/exception di dalam section
  tidak dihapus.
- Daftar kandidat entri dibersihkan (final ditentukan setelah verifikasi
  fixture): Import (1), Exception (3, setelah `RtlAddFunctionTable`; byte
  tabel tetap), BaseReloc (5), Debug (6), TLS (9, pastikan loader-owned TLS
  tidak membaca ulang directory), LoadConfig (10, lewati bila ada GuardCF
  aktif), BoundImport (11), IAT (12), DelayImport (13). **Jangan** hapus
  Export (0) dan Resource (2); jangan sentuh tabel exception/IAT yang sudah
  ter-resolve.
- Kegagalan clean harus dilaporkan eksplisit (`Cleanup`/error stage) dengan
  kebijakan free/leak yang konsisten; image yang sudah menjalankan DllMain
  tetapi gagal dibersihkan tidak boleh membuat target crash diam-diam.
- Test: baca header mapped via `RemoteMemory` dan cek entri terpilih nol;
  export `magic_value`/`GetProcAddress` tetap jalan; import/exception/TLS
  fixture tetap jalan; header page tetap RO setelah clean; tidak ada RWX.

### 4.5 TLS loader-owned

- Gate per-build: baca identitas ntdll target (TimeDateStamp, SizeOfImage,
  machine) dan cocokkan dengan tabel exact-build; validasi prologue byte
  sebelum memanggil. Tidak pernah menebak RVA.
  **Update M9.7:** resolusi RVA tidak lagi mengandalkan tabel exact-build
  sebagai jalur utama. `vein::loadedr::resolve_ntdll_tls_symbols`
  (`src/loadedr/ntdll_symbols.cpp`) membaca record CodeView `RSDS` dari
  header ntdll target di memori, mengambil PDB yang cocok (cache lokal
  `%LOCALAPPDATA%\Vein\symbols`, fallback ke symbol server Microsoft), lalu
  mem-parse dengan `pdbview` (pepdb, `thirdparty/pepdb`) untuk memperoleh
  `LdrpHandleTlsData` dan `LdrpTlsList`. Ini berlaku untuk build apa pun yang
  PDB-nya dipublikasikan, termasuk build yang belum pernah di-spike.
  Tabel exact-build kini **fallback legacy** untuk host tanpa akses simbol.
  Gate prologue byte di stub tetap dipertahankan sebagai verifikasi akhir:
  RVA dari PDB tidak pernah dipercaya begitu saja.
  Detail yang harus ditangani resolver: ntdll x86 memakai PDB bernama
  `wntdll.pdb` (bukan `ntdll.pdb`) dan simbol internalnya ter-dekorasi
  (`_LdrpHandleTlsData@4`, `_LdrpTlsList`) karena stdcall, sedangkan x64 tidak
  berdekorasi. Nama cocok bila sama persis, `_<name>`, atau
  `_<name>@<digits>`. Hasil resolusi di-cache per identitas PDB (GUID + age)
  di memori agar injeksi berulang tidak menyentuh symbol server lagi. Catatan implementasi M9.6:
  ntdll x86 dimulai dengan `push imm32` yang immediate-nya di-relocate saat
  load (on-disk != in-memory), jadi gate x86 memvalidasi 4 byte pertama
  (`6a 70 ...`/`6a 68 ...`) saja; x64 memvalidasi 8 byte penuh (RIP-relative,
  stabil di memori). Tabel build memakai TimeDateStamp ntdll **yang dimuat**
  di memori (bisa berbeda dari file di disk karena hotpatch).
  Fakta x64 yang sudah terverifikasi di lingkungan ini: ntdll TimeDateStamp
  `0xA2B84216`, SizeOfImage `0x26C000`, `LdrpHandleTlsData` RVA `0x64070`
  (argumen tunggal `rcx`), `LdrpTlsList` RVA `0x1D1938`; fungsi menulis
  `word [Entry+0x6E] = 0xFFFF`, tidak menjalankan callback, dan no-op bila
  entry tidak ter-link ke loader list. Fakta x86 + prologue + layout entry
  harus dikumpulkan di phase 0 (jangan hardcode tanpa verifikasi).
- Bangun `LDR_DATA_TABLE_ENTRY` fabricated di remote (BaseDllName/FullDllName
  wide string, DllBase = image base tergeser, EntryPoint, SizeOfImage, flag
  yang dipelajari live) dan link ke tiga list `PEB->Ldr`
  (InLoadOrder/InMemoryOrder/InInitializationOrder) serta `LdrpTlsList`
  sesuai layout yang terverifikasi. Panggil `LdrpHandleTlsData(entry)` dari
  shellcode; callback TLS tetap dijalankan eksplisit oleh shellcode (loader
  tidak menjalankannya). Pada sukses, jangan clear slot TLS thread injeksi
  dan jangan `HeapFree` blok — loader yang memiliki TLS untuk thread
  berikutnya/teardown.
- Lifetime/rollback: entry + nama harus hidup selama modul terdaftar di
  loader list; strategi ownership (blok host-owned terpisah vs menempel pada
  alokasi image) dan unlink saat `release_image` / rollback DllMain FALSE
  harus dirancang agar tidak meninggalkan pointer dangling di list target.
  Fallback bila build tak dikenal atau entry gagal: manual TLS existing
  (dengan catatan keterbatasan), atau error tahap `Tls` yang eksplisit.
  **Rollback TLS loader-owned DITUNDA** (keputusan pemilik proyek,
  2026-12-19): M9.6 hanya mengimplementasikan jalur sukses; kegagalan setelah
  TLS dimiliki loader me-leak entry/image secara sengaja dan melaporkan error
  eksplisit. `release_image` menolak hasil loader-owned sampai tugas lanjutan
  selesai. Spesifikasi lengkap ada di `docs/M9-FUTURE-TASKS.md`.
- Test: fixture `__declspec(thread)` — thread injeksi melihat nilai callback
  (`0x11223344`), thread baru yang dibuat setelah injeksi melihat template
  default (`0xABCDEF01`), callback berjalan sekali; tidak ada double-free
  saat thread/process exit; test fallback untuk gate build (bila bisa
  disimulasikan).

### 4.6 SEH x86

- Phase 0 spike: buat fixture x86 dengan `__try/__except` atau
  `RaiseException` yang handler-nya berada di image mapped, jalankan lewat
  ManualMap existing, catat apakah handler diterima atau ditolak SafeSEH /
  `RtlPcToFileHeader` karena modul tidak ada di loader list.
- Implementasi sesuai hasil spike: kandidat utama adalah memakai fabricated
  loader entry (shared dengan TLS loader-owned) agar `RtlPcToFileHeader`/
  validasi SEH menemukan modul citra; bila perlu validasi load config
  `SEHandlerTable` (SafeSEH) dan/atau registrasi exception yang tidak
  menebak alamat. Jangan mematikan SafeSEH secara global.
- Pastikan registrasi SEH berjalan sebelum DllMain dan di-rollback bila
  DllMain FALSE. x64 tetap memakai `RtlAddFunctionTable` existing.
- Test: export fixture `seh_probe_value()` yang memicu exception tertangani
  dan mengembalikan tag hasil; verifikasi di x86 host→x86 target dan
  x64 host→x86 target (fixture cross). Tambah regression x64 untuk unwind/
  exception existing.
- Implementasi M9.7 (hasil): x86 sudah memakai frame-based SEH secara
  default (tidak ada tabel `RUNTIME_FUNCTION` yang perlu didaftarkan), jadi
  tidak ada perubahan mekanisme; yang ditambahkan adalah **verifikasi nyata
  cross-arch**: fixture `vein_target_x86.exe` (target helper) di-spawn dari
  host x64, lalu fixture x86 di-ManualMap dan export `seh_probe_remote`
  dijalankan lewat `RemoteExecutor` (`BasicExecution`). Probe mengembalikan
  `0x5E4A5E4A` (exception tertangani) di target x86. `seh_probe_remote`
  memakai satu argumen agar kontrak `Ptr routine(Ptr)` + `ret 4` stdcall
  seimbang. Arah x86 host → x64 target tidak bisa diuji: WOW64 tidak boleh
  `NtCreateThreadEx` ke proses x64 native (`STATUS_ACCESS_DENIED`), sehingga
  test men-skip dengan pesan eksplisit.

## 5. Urutan implementasi & checkpoint commit

Setiap checkpoint: build x64+x86, `ctest` hijau (6/6 + test baru), tidak ada
residu RWX, tidak ada handle leak; commit di `dev`.

1. **M9.0 — Spike & fixture (tanpa ubah perilaku publik default):**
   kumpulkan fakta ntdll x64/x86 (export loader lock, RVA TLS/entry),
   uji kombinasi `NtCreateSection`/`NtMapViewOfSection` (termasuk cross
   x86→x64), uji struktur `LDR_DATA_TABLE_ENTRY`/`LDRP_TLS_ENTRY` dan
   prologue `LdrpHandleTlsData`; tambah export fixture M9 (SEH, TLS thread)
   dan test placeholders/skip.
2. **M9.1 — Plumbing API/result:** `Options::image_shift`,
   `InjectionResult::remote_alloc_kind`, `vein::release_image`, stage baru,
   binding ntdll section, refactor `prepare_mapped_image` menjadi langkah
   sink-agnostic. Test lama tetap lulus.
3. **M9.2 — Section mapping:** implementasi + fallback copy + release view;
   test `MEM_MAPPED` + fungsional.
4. **M9.3 — Shift image:** implementasi alokasi+shift+proteksi prefix/suffix;
   test relokasi/self addr/release.
5. **M9.4 — Loader lock:** modul lock/unlock in-target + release semua jalur;
   test tidak deadlock.
6. **M9.5 — Clean data directories:** host clean setelah Protect; test entri
   nol + IAT/export/exception/TLS tetap jalan.
7. **M9.6 — TLS loader-owned:** fabricated loader entry + gate build + link
   `LdrpTlsList` + `LdrpHandleTlsData` + callback; fallback manual; test
   thread baru. Rollback TLS loader-owned ditunda ke
   `docs/M9-FUTURE-TASKS.md`.
8. **M9.7 — SEH x86:** mekanisme sesuai spike + fixture test x86.
9. **M9.8 — Hardening & dokumentasi:** stress dengan fitur aktif, failure
   path (DllMain FALSE + rollback loader entry/TLS/dir), cross-bitness,
   README + PRD status M9, catatan residual risks.

### 5.1 Catatan M9.8 (hasil hardening)

- `hardening_test` sekarang sadar loader-owned TLS: setiap hasil stress
  dihitung `released` (manual TLS) atau `refused` eksplisit
  (`ErrorCode::Unsupported` untuk loader-owned) — tidak ada image yang
  di-unmap diam-diam. Stress 100 iterasi lulus tanpa kebocoran handle.
- Uji residu RWX diperluas ke blok metadata loader (terpisah pada
  `SectionView`, embedded tail pada `PrivateAllocation`) dan ke seluruh
  alokasi private (image + tail): tidak ada `PAGE_EXECUTE_READWRITE`.
- Cross-bitness: arah x64 host → x86 target adalah satu-satunya arah
  lintas-bitness yang bisa mengeksekusi thread; arah x86 host → x64 target
  ditolak OS (`NtCreateThreadEx` → `STATUS_ACCESS_DENIED`) dan didokumentasikan
  di matriks README + PRD.
- Residual risk tetap: rollback TLS loader-owned (ditunda,
  `docs/M9-FUTURE-TASKS.md`), variasi build ntdll di luar tabel exact-build
  (fallback manual TLS), dan loader lock yang bisa tertahan pada timeout.
- Status: M0–M9 selesai; `ctest` x64 6/6 dan x86 6/6; mode manual map (mm,
  mmf, mmft, fallback, shift, seh, cross, crossseh, loader, ll, facade)
  lulus di kedua build host.

## 6. Risiko & pertanyaan terbuka

- **Urutan Protect vs DllMain** di PRD vs implementasi M4 saat ini (§3).
- **Release section view** mengubah kontrak `remote_alloc_base`/cara caller
  membebaskan image; perlu tambahan helper/field publik (§2).
- **Shift + section mapping**: view section tidak bisa punya prefix di dalam
  alokasi yang sama; pilih fallback copy untuk shift atau semantik bias base.
- **x86 host → x64 target**: pointer width WOW64 pada `NtMapViewOfSection`
  dan `NtUnmapViewOfSection`; bila gagal/gidak aman, fallback copy.
- **Clean directories**: LoadConfig/CFG, Exception, dan TLS directory bisa
  masih dibaca runtime/loader; verifikasi fixture dan pertahankan yang tidak
  aman.
- **LdrpHandleTlsData/struktur loader**: undocumented, berubah antar build;
  RVA diresolusi dari PDB target (pepdb/pdbview) dengan tabel exact-build
  sebagai fallback, dan gate prologue byte tetap wajib sebelum dipanggil.
  Risikonya bergeser dari "build tidak dikenal" ke "PDB tidak tersedia /
  tidak cocok": host offline atau tanpa symbol path jatuh ke tabel legacy,
  dan build di luar tabel itu memakai jalur TLS manual.
- **Lifetime loader entry**: unlink/rollback saat DllMain FALSE, release
  helper, dan timeout leak; jangan tinggalkan list target menunjuk memory
  yang sudah di-free. Sementara ini rollback TLS ditunda: hasil loader-owned
  tidak boleh di-release dan kegagalan pasca-TLS me-leak secara eksplisit
  (lihat `docs/M9-FUTURE-TASKS.md`).
- **Loader lock saat timeout**: lock bisa tertahan oleh thread target yang
  timeout; dokumentasikan dengan jelas.
- **SEH x86**: hasil bergantung perilaku SafeSEH/module lookup Windows target;
  selesaikan lewat spike sebelum memilih mekanisme.
