# PRD — Vein

**Status:** v1 selesai (M0-M6); M7 selesai; M8 ditunda (`docs/M8-NOTES.md`); M9 selesai (M9.0-M9.8 + C1-C8 dan audit follow-up, lihat `docs/M9.md`)
**Branch:** `dev`
**Tanggal:** 2026-12-27
**Referensi:** kode legacy `Injector/` (hanya ada di branch `main`; tidak lagi
ada di branch pengembangan)

---

## 1. Ringkasan Produk

**Vein** adalah library injeksi DLL Windows untuk arsitektur x86 dan x64 yang dirancang
ulang dari kode lama `Injector` (`insomnia::injector`). Vein berdiri sendiri
(standalone) tanpa ketergantungan pada `InsomniaCore`, memakai `asmjit` untuk
pembangkitan shellcode, dan mendukung injeksi **same-arch maupun cross-bitness**
(x64 host → x86 target dan x86 host → x64 target).

Vein menyediakan dua metode injeksi (`LoadLibraryX`, `ManualMap`) dan dua metode
eksekusi (`NtCreateThreadEx`, `ThreadHijack`) dengan perbaikan menyeluruh pada bug
lifetime, kode generasi, penanganan error, dan portabilitas arsitektur yang ditemukan
di kode lama.

Fitur post-v1 (FR-12 s.d. FR-14, milestone M7–M9) mencakup varian injeksi
berbasis loader, metode eksekusi shellcode tambahan, dan fitur ManualMap.
Statusnya berbeda per fitur: `LdrLoadDll` (dan `LoadLibraryX` yang kini
memanggil `LoadLibraryExW` dengan `load_flags`) serta fitur ManualMap M9
selesai; `LdrpLoadDll`/`LdrpLoadDllInternal` tetap `Unsupported`; metode
eksekusi tambahan M8 ditunda. Status rinci tercatat di §14a–§14c dan
`docs/M8-NOTES.md`.

### 1.1 Tujuan

1. Menyediakan API injeksi yang aman, deterministik, dan mudah dilaporkan errornya.
2. Mendukung x86 dan x64 dalam satu codebase, termasuk injeksi lintas bitness.
3. Menghilangkan ketergantungan pada alamat API host di dalam shellcode (ASLR-safe,
   cross-bitness-safe).
4. Memperbaiki seluruh bug kritis kode legacy dan menyediakan lifecycle remote stub
   yang bebas use-after-free.
5. Menyediakan pipeline ManualMap lengkap: mapping, relokasi, security cookie,
   import & delay import, exception, TLS, proteksi halaman, dan DllMain.

### 1.2 Non-Tujuan (v1)

- Injeksi ke proses sistem yang dilindungi (PPL/protected process) tidak dijamin.
- Fitur cloaking lanjutan (erase header, fake header, unlink PEB, fake thread id,
  hijack handle, dll.) hanya disiapkan slot opsinya; implementasi bertahap di luar
  inti v1. Sebagian opsi ManualMap terkait (shift image, clean data directories)
  direncanakan di FR-14.
- Metode injeksi berbasis loader internal dan metode eksekusi non-thread
  (FR-12/FR-13) bersifat eksperimental/undocumented dan tidak termasuk kriteria
  penerimaan v1 (§7).
- Dukungan Linux/macOS atau arsitektur ARM/ARM64.
- ThreadHijack dari host x86 ke target x64 (tidak didukung, lihat §5.2).
- API C (v1 hanya C++23).

---

## 2. Latar Belakang: Masalah pada `Injector` Lama

Analisis kode legacy menghasilkan temuan berikut yang menjadi dasar kebutuhan Vein.

### 2.1 Bug kritis

| # | Masalah | Lokasi lama |
|---|---|---|
| C-1 | **Use-after-free shellcode**: stub remote dibebaskan saat `execute()` selesai padahal thread target masih mengeksekusi `ret` / `jmp` di dalam stub | `Shellcode::~Shellcode`, `Executor<ThreadHijack>` |
| C-2 | **Security cookie salah tulis**: cookie ditulis ke field `LoadConfig.SecurityCookie` (yang berisi VA pointer), bukan ke variabel yang ditunjuknya | `IntiliazeCookieModule` |
| C-3 | **VEH handler salah referensi**: handler di-copy ke `base + SizeOfImage`, tetapi data `pImageBase`/`pImageSize` diakses RIP-relative ke `.data` shellcode asli | `ExceptionModule` |
| C-4 | **ManualMap gagal dengan `DllFile::from_file`**: `DllFile` hanya menyimpan path, sedangkan modul manual map memanggil `get_memory_data()` → `bad_variant_access` | `DllFile`, `ManualMap` |
| C-5 | **ThreadHijack salah memilih thread & double resume**: perbandingan TID dengan thread host tidak relevan; kandidat terakhir dipakai bila tidak ada yang cocok; `resume_thread` dipanggil dua kali di jalur error | `Executor<ThreadHijack>` |
| C-6 | **`NtCreateThreadEx` tidak membaca hasil**: wait pada handle yang bisa null; `ExecutionContext` (state/result/win32_error) tidak pernah dibaca | `Executor<NtCreateThreadEx>` |

### 2.2 Kelemahan serius

| # | Masalah | Lokasi lama |
|---|---|---|
| M-1 | Upper YMM / x87 / MXCSR tidak dipreservasi pada hijack; `movdqu` XMM dapat merusak state thread | `ThreadHijackModule` |
| M-2 | Alamat API host (`LI_FN(...)`) ditanam absolut ke shellcode → rapuh terhadap ASLR dan mustahil cross-bitness | `LoadLibraryModule`, `NtAllocModule`, dll. |
| M-3 | Shellcode berakhir `PAGE_EXECUTE_READWRITE` permanen; error asmjit & status tulis remote tidak dicek | `Shellcode::build` |
| M-4 | Delay import tidak ditangani; IAT ditulis tanpa validasi/null-check | `LoadImportModule` |
| M-5 | TLS hook bergantung signature scan ntdll **host** dan struct `TLS_ENTRY` campur `IMAGE_TLS_DIRECTORY` 32-bit | `LdrpHandleTlsDataModule`, `LdrpTlsListModule` |
| M-6 | Parser/iterasi PE tanpa validasi batas; `DllFile` hanya mengecek byte `MZ` | `DllFile`, pemakaian `Pe::Pe64File` |
| M-7 | Namespace campur (`insomnia::` vs `Insomnia::`), header yatim (`shellcode_builder.hpp`, `context.hpp`), sumber mati penuh komentar | banyak file |
| M-8 | Opsi (`CloackOptions`, `ManualMapOptions`, `ThreadCreationOptions`) tidak terhubung ke pipeline | `options.hpp` — **direvisi**: bitmask opsi legacy dipetakan ke `InjectionParam::options`; bit `ManualMapOptions` yang didukung terhubung ke pipeline, sisanya ditolak `Unsupported` |

---

## 3. Pengguna & Use Case

- **Pengembang tooling/testing** yang perlu memuat DLL uji ke proses target (same-arch
  maupun cross-arch) dan menerima hasil/hasil error yang jelas.
- **Peneliti keamanan/internal** yang memerlukan manual mapping tanpa memanggil
  `LoadLibrary` target.
- **Pipeline otomatis** yang memerlukan library statis standalone di proyek C++23
  dengan build CMake.

Use case utama:

1. Menyuntik DLL x64 ke proses x64 via `ManualMap` + `NtCreateThreadEx`, lalu membaca
   `imageBase`, hasil `DllMain`, dan `Win32Error`.
2. Menyuntik DLL x86 ke proses x86 (atau x64 host → target x86) via `LoadLibraryX`.
3. Menyuntik via `ThreadHijack` pada thread target yang sedang waiting, tanpa merusak
   state thread.
4. Mendapatkan laporan tahap kegagalan yang spesifik (mis. gagal di tahap TLS vs
   DllMain mengembalikan FALSE).
5. Menjalankan injeksi berulang (stress) tanpa crash/leak akibat lifetime stub.

---

## 4. Lingkup Fungsional (v1)

### 4.1 FR-1 Deteksi & abstraksi proses target

- Membuka proses berdasarkan PID dengan hak akses minimal sesuai operasi.
- Deteksi arsitektur target via `IsWow64Process2`, fallback `IsWow64Process` + arch host.
- `Process` RAII (handle ditutup otomatis).
- `RemoteMemory`: `read`, `write`, `allocate`, `protect`, `free` dengan pointer
  target-width dan status error eksplisit.
- Kebijakan alokasi **low (<4 GB)** untuk target x86 dan untuk host x86 → target x64.
- `ProcessesSnapshot` yang aman (enumerasi proses/thread via
  `NtQuerySystemInformation(SystemProcessInformation)` dengan validasi).

### 4.2 FR-2 Parser PE

Vein memakai `peview` dari `pepdb` (header `peview/pe.hpp`,
`namespace Pe`) sebagai satu-satunya PE parser, dipakai host-side. `vein::Image`
membungkus buffer + `Pe::PeView<Arch::X32|X64, ImgType::File>` (arch eksplisit
per target, bukan `Arch::Native`) dan melakukan validasi ketat sebelum view
dipakai.

- Mendukung PE32 dan PE32+.
- Validasi bounds untuk DOS/NT header, section table, data directory, dan tabel
  import/relokasi (dilakukan peview); menolak image invalid/terpotong dengan
  error deskriptif.
- Iterasi relocation: `HIGHLOW` (x86), `DIR64` (x64).
- Iterasi import (name & ordinal) dan delay import, termasuk fallback
  `OriginalFirstThunk == 0` dan descriptor delay-import non-RVA-based
  (dilakukan peview).
- Ekstraksi: header, section, TLS directory, dan entry point RVA dari
  `Pe::PeView`. Data directory (termasuk exception dan load config) dibaca
  langsung dari optional header.
- `pe/` lama (parser in-house) sudah dihapus; satu-satunya sumber parsing PE
  kini peview.

### 4.3 FR-3 Sumber DLL (`Image`)

- `Image::from_file(path)` membaca file ke buffer lalu memvalidasi.
- `Image::from_memory(span)` memvalidasi buffer.
- `LoadLibraryX` membutuhkan path file; `ManualMap` membutuhkan bytes image.
  Ketidakcocokan menghasilkan error yang jelas (bukan `bad_variant_access`).

### 4.4 FR-4 Codegen shellcode

- `asmjit::Environment` dibuat sesuai **arsitektur target** (bukan host).
- Sistem modul dengan dependency (`depends_on`) dan deduplikasi simbol.
- `SymbolId` typed (hash FNV-1a consteval) + pencatatan nama untuk diagnostik.
- Embed data ke section data; tata letak final dipisah page-aligned: halaman kode
  (`RX`) dan halaman data (`RW`).
- Alur: compile → `finalize` (cek error) → flatten → resolve fixup →
  `relocate_to_base` → alokasi remote (low bila perlu) → tulis → `NtProtect` →
  eksekusi.
- Tidak ada alamat host yang ditanam ke shellcode. Semua API di-resolve di target.

### 4.5 FR-5 Resolver in-target

- Walk PEB → Ldr → daftar modul (by name hash, case-insensitive).
- Parsing export table: name, ordinal, forwarder.
- `GetModuleHandle`, `GetProcAddress`, `LoadLibraryA/W` berbasis resolver ini.
- Pattern finder di dalam target (untuk `LdrpHandleTlsData`/`LdrpTlsList`) membaca
  memori ntdll target, bukan host.

### 4.6 FR-6 Metode injeksi: `LoadLibraryX`

- Menyuntikkan stub yang memanggil `kernel32!LoadLibraryExW(path, nullptr, load_flags)`
  di target; `Options::load_flags` (bitmask `LoadLibraryFlag`) memilih flag
  `LOAD_LIBRARY_*`, default 0.
- Path file ditulis ke buffer remote UTF-16 (null-terminated), tidak di-embed.
- Mengembalikan `HMODULE` hasil di `InjectionResult`.

> **Status:** terimplementasi (M4; memakai `LoadLibraryExW` sejak M7 dan
> `InjectionType::LoadLibraryExW` yang terpisah dihapus). Varian loader lain
> direncanakan di FR-12.

### 4.7 FR-7 Metode injeksi: `ManualMap`

Tahap berurutan di dalam shellcode target; setiap kegagalan mencatat tahap + status
dan melakukan rollback (free image) bila memungkinkan:

1. **Map**: alokasi `SizeOfImage` (coba `ImageBase`, fallback alamat lain; low bila
   diperlukan), copy header + section, zero-fill virtual tail.
2. **Reloc**: `DIR64` (x64) / `HIGHLOW` (x86); skip jika delta 0.
3. **Cookie**: regenerasi `__security_cookie` dan tulis ke alamat yang ditunjuk
   field `LoadConfig.SecurityCookie`.
4. **Imports**: normal + delay import; resolusi via resolver target; tangani ordinal;
   tulis IAT dengan validasi batas.
5. **Exception**: x64 — VEH self-contained (data berada di dalam blok yang dicopy) +
   `RtlAddVectoredExceptionHandler` + `RtlAddFunctionTable`. x86 — frame-based
   SEH (tanpa `RUNTIME_FUNCTION`; x86 tidak punya tabel itu), diverifikasi lewat
   fixture `seh_probe_value`/`seh_probe_remote` (M9.7), termasuk x64 host → x86
   target.
6. **TLS**: `LdrpHandleTlsData` via scan ntdll target, panggil callback, unlink dari
   `LdrpTlsList`; fallback manual (index + callback thread saat ini) atau error tahap
   TLS yang eksplisit.
7. **Protect**: `NtProtectVirtualMemory` per section sesuai karakteristik + header RO.
8. **DllMain**: panggil `DLL_PROCESS_ATTACH` dengan `lpReserved` dari user data;
   laporkan hasil boolean.
9. Kembalikan `imageBase` + status ke host.

> **Status:** terimplementasi di v1 untuk Map/Reloc/Cookie/Imports/Exception
> (x64)/TLS-manual/Protect/DllMain (M4). Detail yang masih menjadi pekerjaan
> lanjutan: section mapping via `NtMapViewOfSection` (saat ini copy header +
> section ke buffer termap host-side), loader lock, shift image, clean data
> directories, TLS loader-owned, dan SEH x86 — lihat FR-14.

### 4.8 FR-8 Metode eksekusi: `NtCreateThreadEx`

- Membuat remote thread pada entri stub.
- Menunggu handle thread dengan timeout yang dapat dikonfigurasi.
- Membaca `ExecutionContext` remote setelah thread selesai → `{status,
  module_result, win32_error, stage, timed_out}`.
- Membebaskan stub hanya setelah thread benar-benar exit.

### 4.9 FR-9 Metode eksekusi: `ThreadHijack`

- Enumerasi thread target; pilih kandidat: state `Waiting`, bukan `Suspended`/`WrQueue`,
  prioritas thread yang RIP/EIP-nya berada di ntdll (wait).
- Suspend, ambil context asli (native untuk same-arch; `Wow64GetThreadContext` untuk
  x64 host → target x86), build stub sesuai arch, set RIP/EIP ke stub, resume.
- Preservasi state lengkap: GPR, RFLAGS, FPU/SSE via FXSAVE/FXRSTOR; XSAVE/XRSTOR
  untuk upper YMM bila CPU mendukung.
- Rollback: setiap jalur gagal me-restore context asli dan me-resume thread tanpa
  resume ganda.
- Tunggu `Completed` dengan timeout; sebelum free, verifikasi RIP/EIP sudah keluar
  dari rentang stub. Bila tidak dapat diverifikasi → quarantine (tidak free) daripada
  crash.
- x86 host → x64 target: tidak didukung (`UnsupportedCrossBitness`).

> **Status:** terimplementasi di v1 (M3). Metode eksekusi tambahan
> (`SetWindowsHookEx`, `QueueUserAPC`, `KernelCallback`, `FakeVEH`)
> direncanakan di FR-13.

### 4.10 FR-10 Manajemen lifetime & hasil

- Semua alokasi remote dibungkus RAII; stub punya pemilik yang jelas.
- `ExecutionContext` remote memakai ordering release/acquire pada field state.
- Timeout default dapat dikonfigurasi lewat `Options`.
- `InjectionResult` berisi: `image_base_or_module`, `module_result`, `win32_error`,
  `stage`, `timed_out`, `remote_alloc_base`, `remote_alloc_size`.
- Tidak ada exception untuk error runtime; semua dikembalikan sebagai `Result<T>`
  dengan `Error { code, stage?, ntstatus?, win32_error?, message }`.

### 4.11 FR-11 API publik

```cpp
namespace vein {

enum class InjectionType { LoadLibraryX, ManualMap };
enum class ExecutionType { NtCreateThreadEx, ThreadHijack };

using OptionsType = std::uint32_t;
enum class CloakOptions : std::uint8_t { /* ... */ };
enum class ThreadCreationOptions : std::uint8_t { /* ... */ };
enum class ManualMapOptions : std::uint8_t {
  MapFromMemory = 12, ShiftModuleBase, NoResolveImport, NoResolveDelayImport,
  NoExcuteTls, NoEnableExceptions, NoSetPageProtections, NoRunDllMain,
  RunUnderLdrLock, CleanDataDir, LinkModule,
};
// set_option / unset_option / make_options / has_option (constexpr)
enum class LogLevel : std::uint8_t { Trace = 0, Debug, Info, Warn, Error };
using LogFn = std::function<void(LogLevel, std::string_view, void*)>;

struct InjectionOptions {
  std::chrono::milliseconds timeout{5000};
  std::uintptr_t user_data{0};   // lpReserved DllMain(DLL_PROCESS_ATTACH)
  OptionsType options{0};        // 0 == kDefaultManualMapOptions
  std::uint32_t load_flags{0};   // LoadLibraryX -> LoadLibraryExW dwFlags
  LogFn log{};                   // callback log user-defined (host-side)
  void* log_context{nullptr};
  // kompatibilitas: dllmain_reserved, flags
};
using Options = InjectionOptions;

// API sekali-panggil (aggregate, designated initializers):
//   vein::InjectionParam param{ .pid = pid, .image = image,
//       .method = vein::InjectionType::LoadLibraryX,
//       .execution_type = vein::ExecutionType::NtCreateThreadEx, ... };
//   auto r = vein::inject(param);
struct InjectionParam {
  std::uint32_t pid{0};
  Process* process{nullptr};
  Image image{};
  std::optional<InjectionType> method{};
  std::optional<InjectionType> injection_type{};      // alias
  std::optional<ExecutionType> execution_type{};
  std::chrono::milliseconds timeout{5000};
  std::uintptr_t user_data{0};
  OptionsType options{0};
  std::uint32_t load_flags{0};
  LogFn log{};
  void* log_context{nullptr};
  std::uintptr_t dllmain_reserved{0};
  std::uint32_t flags{0};
};

Result<InjectionResult> inject(const InjectionParam& param);

// Nilai tambahan FR-12/FR-13 (post-v1):
//   InjectionType: LdrLoadDll (terimplementasi), LdrpLoadDll,
//                  LdrpLoadDllInternal (sengaja Unsupported)
//   ExecutionType: SetWindowsHookEx, QueueUserAPC, KernelCallback, FakeVEH

class InjectionBuilder {
public:
  InjectionBuilder& pid(std::uint32_t);
  InjectionBuilder& process(Process&);
  InjectionBuilder& image(const Image&);
  InjectionBuilder& method(InjectionType);
  InjectionBuilder& execution_type(ExecutionType);
  InjectionBuilder& timeout(std::chrono::milliseconds);
  InjectionBuilder& user_data(std::uintptr_t);
  InjectionBuilder& options(OptionsType);
  InjectionBuilder& load_flags(std::uint32_t);
  InjectionBuilder& log(LogFn, void* context = nullptr);
  Result<InjectionResult> inject() const;
};

} // namespace vein
```

Public invocation has two styles: `InjectionParam` with `vein::inject(param)`,
or the fluent `InjectionBuilder`. Positional injection overloads have been
removed. `ManualMapOptions::ShiftModuleBase` is opt-in and omitted from the
default options; when enabled, Vein chooses a system-RNG, 64 KiB-aligned shift
between 64 KiB and 16 MiB. The caller cannot provide a numeric shift.

- `vein/vein.hpp` sebagai single public include.
- Engine internal templated (`Engine<TraitsX86>`, `Engine<TraitsX64>`) dengan
  dispatch runtime berdasarkan arch target.
- Build menghasilkan static library `vein` dengan target CMake `vein::vein`.

### 4.12 FR-12 Metode injeksi berbasis loader (post-v1, direncanakan)

Varian metode injeksi yang memanfaatkan loader target alih-alih manual map.
Semua varian berbagi kontrak hasil v1 (`Result<InjectionResult>` dengan
`image_base_or_module` = base modul, `module_result` = nilai balik loader)
dan tetap menolak ketidakcocokan arsitektur dengan `ArchMismatch`.

| Metode | Rencana | Catatan / prasyarat |
|---|---|---|
| `LdrLoadDll` | Export ntdll `LdrLoadDll(SearchPath, DllCharacteristics, ModuleFileName, &BaseAddress)` dipanggil in-target via resolver FR-5 | Butuh `UNICODE_STRING` + `PWSTR` remote yang divalidasi; status `NTSTATUS` dilaporkan di `Error.nt_status` |
| `LdrpLoadDll` | Fungsi internal ntdll (tidak diekspor), dilokalisasi per-build lewat scan ntdll target | Signature/RVA berubah antar build Windows; harus digate pada TimeDateStamp ntdll target dengan fallback/error eksplisit — tidak boleh menebak alamat |
| `LdrpLoadDllInternal` | Jalur internal terdalam ntdll yang dipakai `LdrpLoadDll` | Paling rapuh (undocumented, signature berubah); hanya bila signature terverifikasi, fallback wajib |

- Semua varian internal mewajibkan validasi resolusi in-target (PEB/export
  walk atau pattern scan terbaca-batas di ntdll target, bukan host) dan
  melaporkan kegagalan resolusi sebagai tahap/error eksplisit, bukan crash.
- Loader lock target dipegang oleh loader itu sendiri; pemanggil tidak boleh
  memanggil varian ini dari konteks yang sudah memegang loader lock target
  (lihat juga FR-14).

### 4.13 FR-13 Metode eksekusi shellcode tambahan (post-v1, direncanakan)

Metode eksekusi adalah cara host memicu `routine(argument)` stub di target.
Kontrak `BasicExecution` (M3) tetap menjadi acuan: stub menulis `result`,
`win32_error`, dan `state=Finished` terakhir; host me-reclaim region hanya
setelah thread yang mengeksekusi tidak lagi mereferensikannya.

| Metode | Rencana | Catatan / risiko |
|---|---|---|
| `SetWindowsHookEx` | Pasang hook terbatas (mis. `WH_GETMESSAGE`/`WH_CALLWNDPROC`) dengan proc stub, picu pesan, lalu lepas hook | Butuh thread target dengan message loop berversi GUI; proc harus `UnhookWindowsHookEx` setelah selesai; tidak cocok untuk proses console murni |
| `QueueUserAPC` | `NtQueueApcThread` ke thread yang alertable/waiting, dengan APC routine = stub | Target harus berada dalam alertable wait; sama seperti hijack, wajib verifikasi thread tidak lagi mengeksekusi stub sebelum free |
| `KernelCallback` | Picu callback kernel→user (mis. via `NtUserDispatchMessage`/window message) yang diarahkan ke stub | Undocumented (`win32u`); sangat build-sensitive; hanya dengan validasi resolusi per-build dan fallback error |
| `FakeVEH` | Daftarkan vectored exception handler palsu lalu picu exception terencana sehingga handler (stub) dijalankan oleh dispatcher | Handler harus terverifikasi terdaftar sebelum trigger; exception yang tidak tertangani dengan benar dapat membunuh proses target — jalur aman wajib diuji terpisah |

- Setiap metode baru wajib memenuhi disiplin M3: timeout eksplisit,
  tidak ada free sebelum thread selesai/terverifikasi keluar dari stub,
  dan region yang bocor pada timeout didokumentasikan (bukan diam-diam).
- Kombinasi yang tidak didukung (mis. `QueueUserAPC` pada thread
  non-alertable, `SetWindowsHookEx` tanpa GUI thread) ditolak dengan error
  eksplisit, bukan hang.

### 4.14 FR-14 Fitur ManualMap tambahan (post-v1, direncanakan)

Melengkapi pipeline FR-7. Status v1 tercatat per item agar tidak ada klaim
berlebih.

| Fitur | Rencana | Status v1 |
|---|---|---|
| Section mapping | Petakan image via `NtMapViewOfSection`/`NtCreateSection` (file mapping) ketimbang copy host-side | Terimplementasi (M9.2): default file-backed tanpa shift, fallback copy transparan |
| Base relocation | `DIR64` (x64) / `HIGHLOW` (x86); skip bila delta 0 | Terimplementasi (M4) |
| Imports | Normal + delay import via resolver target; tangani ordinal; validasi batas IAT | Terimplementasi (M4) |
| Delayed imports | Normalisasi descriptor VA-based → RVA-based host-side, lalu walk in-target | Terimplementasi (M4) |
| SEH support | x64: `RtlAddFunctionTable`; x86: registrasi frame-based SEH/`RtlAddVectoredExceptionHandler` yang tervalidasi | x64 terimplementasi (M4); x86 frame-based SEH tervalidasi test `seh_probe_value` (M9.7) |
| TLS initialization | Loader-owned: `LdrpHandleTlsData` pada dummy entry yang tidak di-link ke `PEB->Ldr`, node `LdrpTlsList` + callback eksplisit | Manual per-thread terimplementasi (M4); loader-owned sukses terimplementasi (M9.6, gate exact-build/PDB + fallback manual, dua jalur penempatan metadata); rollback node loader-owned terimplementasi (M9 C2/C3: `release_image` men-unlink node lewat `LdrpReleaseTlsEntry` yang terverifikasi) |
| Security cookie initialization | Regenerasi `__security_cookie` yang selaras dan tulis ke VA-nya; perbarui field LoadConfig | Terimplementasi (M4) |
| Loader lock | Pegang `LdrpLoaderLock`/`RtlAcquireLoaderLock` selama tahap yang menyentuh loader state (imports/TLS/entry), lepas sebelum return | Terimplementasi (M9.4): `LdrLockLoaderLock`/`LdrUnlockLoaderLock` dipegang sebelum Imports, dilepas di epilogue |
| Shift image | Geser seluruh citra termap (`base + shift`) dengan relokasi diterapkan terhadap base tergeser; berguna untuk menghindari tabrakan alamat | Terimplementasi (M9.3): alokasi+copy dengan prefix `PAGE_NOACCESS` |
| Clean data directories | Nolkan/bersihkan entri data directory (import, reloc, debug, load config, TLS, …) pada citra termap setelah tahap terkait selesai | Terimplementasi (M9.5): entri terpilih dinolkan, header page RO kembali |

- Fitur yang mengubah citra setelah `DllMain` (shift image, clean data
  directories) harus berjalan setelah `Protect` dan tidak boleh merusak
  IAT yang sudah ter-resolve atau tabel exception yang terdaftar.
- Urutan pipeline tetap Map → Reloc → Cookie → Imports → Exception → TLS →
  Protect → DllMain; fitur baru menyisip sebagai sub-tahap dengan `stage`
  eksplisit bila memungkinkan (MapStage baru ditambahkan tanpa mengubah
  nilai numerik tahap lama).

---

## 5. Kebutuhan Non-Fungsional

### 5.1 Platform & build

- Windows 10/11, MSVC (C++23, `/W4`, `/permissive-`), CMake.
- Dua konfigurasi build host: **Win32 (x86)** dan **x64**.
- Dependency: Windows SDK, ntdll (resolusi dinamis/definisi minimal sendiri),
  `asmjit` (versi dipin via FetchContent/CMake).
- Tidak bergantung pada `InsomniaCore` atau phnt (opsional vendored, bukan wajib).
- Tidak ada `#include` Windows yang bocor ke header publik bila dapat dihindari
  (opsional: opaque handle/PIMPL).

### 5.2 Matriks dukungan cross-bitness

| Host → Target | LoadLibraryX | ManualMap | NtCreateThreadEx | ThreadHijack |
|---|---|---|---|---|
| x64 → x64 | ya | ya | ya | ya |
| x64 → x86 | ya | ya | ya | ya (WOW64 context) |
| x86 → x86 | ya | ya | ya | ya |
| x86 → x64 | parse saja | parse saja | **tidak** — WOW64 tidak bisa `NtCreateThreadEx` ke target x64 native (`STATUS_ACCESS_DENIED`) | **tidak** — error `UnsupportedCrossBitness` |

Catatan post-v1: matriks untuk metode baru (FR-12/FR-13) menyusul per metode
saat diimplementasikan; default untuk kombinasi yang belum terverifikasi
adalah `Unsupported`/`UnsupportedCrossBitness`, bukan asumsi didukung.

### 5.3 Keamanan & keandalan

- Tidak meninggalkan memori `PAGE_EXECUTE_READWRITE`; kode `RX`, data `RW`.
- Tidak ada alamat API host yang di-embed ke target.
- Semua iterator PE bounds-checked; input invalid tidak boleh crash.
- Validasi semua return status NT dan hasil `NtProtect`/`NtWriteVirtualMemory`.
- Tidak ada kebocoran handle (RAII) dan tidak ada UAF stub.

### 5.4 Diagnostik

- Kode error terstruktur (`ErrorCode`) + tahap ManualMap (`MapStage`).
- Nama simbol modul tersedia untuk debugging codegen.
- Logging user-defined (callback host-side `InjectionParam::log(LogLevel, string_view, void*)`) dengan makro tanpa parameter `VEIN_LOG("Log {}", 1)` / `VEIN_LOG_ERROR("This Error {}", err_id)` berbasis `std::format`; di dalam `inject()` makro memakai `ScopedLogSink` thread-local dari `InjectionParam::log`, di luar itu memakai sink global `set_global_log_sink`. Dikompilasi lewat opsi CMake `VEIN_ENABLE_LOG` (default `ON`, `OFF` membuat makro no-op tanpa evaluasi argumen). Pesan log mencakup validasi, alokasi, kegagalan, dan hasil akhir; callback tidak pernah dipanggil dari dalam target.

---

## 6. Arsitektur Ringkas

```
include/vein/
  vein.hpp
  core/{result,error,handle,arch,options}.hpp
  nt/{ntdll,structs}.hpp
  pe/image.hpp
  process/{process,memory,snapshot}.hpp
  codegen/{compiler,module,symbol,traits_x86,traits_x64}.hpp
  remote/{stub,context}.hpp
  shellcode/execution/...
  shellcode/primitives/...
  shellcode/manual_map/...
  engine/engine.hpp
src/
  engine_x86.cpp, engine_x64.cpp
  ... (process, pe, nt, codegen runtime)
tests/
```

Keputusan kunci:

- **Arch sebagai tipe compile-time**: `Traits` mendefinisikan ukuran pointer, akses TEB
  (x86: `fs:[0x18]`, TID `+0x24`, LastError `+0x34`; x64: `gs:[0x30]`, TID `+0x48`,
  LastError `+0x68`), calling convention modul, register argumen, ukuran `CONTEXT`,
  tipe relokasi.
- **Modul shellcode** mengikuti pola lama (`emit`, `requires`, `call`) namun dengan
  error handling, simbol typed, dan data self-contained.
- **Semua operasi yang bergantung pada alamat target** dilakukan di shellcode target
  atau lewat abstraksi pointer target-width.

---

## 7. Kriteria Penerimaan (v1)

1. `LoadLibraryX` dan `ManualMap` berhasil via `NtCreateThreadEx` pada target x64
   (host x64), target x86 (host x86 dan host x64).
2. `ThreadHijack` berhasil dan tidak merusak state thread (GPR, flag, FPU/SSE/YMM)
   pada same-arch dan x64 host → x86 target; x86 host → x64 target mengembalikan
   `UnsupportedCrossBitness`.
3. `ManualMap` melaporkan `imageBase`, hasil `DllMain`, dan `Win32Error` dengan benar;
   DLL dengan relokasi, import, delay import, TLS, dan exception berjalan.
4. Stress injeksi berulang (≥1000 kali) tidak menghasilkan crash, UAF, atau handle
   leak.
5. Input PE invalid/terpotong ditolak dengan error, tanpa crash.
6. Unit test parser PE lulus untuk fixture PE32 dan PE32+.
7. Codegen test memverifikasi modul x86 dan x64 ter-compile dari kedua build host.
8. Tidak ada region remote yang tertinggal `PAGE_EXECUTE_READWRITE` setelah injeksi
   selesai.
9. Laporan kegagalan memuat tahap ManualMap dan status spesifik.

### 7.1 Kriteria tambahan post-v1 (direncanakan, FR-12 s.d. FR-14)

10. `LdrLoadDll` berhasil same-arch dan cross-arch yang didukung; varian
    internal (`LdrpLoadDll`, `LdrpLoadDllInternal`) hanya berjalan bila
    signature ntdll target terverifikasi (gate TimeDateStamp), selain itu
    gagal dengan error eksplisit tanpa crash.
11. Setiap metode eksekusi baru (FR-13) memenuhi disiplin M3: tidak ada
    UAF stub, timeout perilaku-terdokumentasi, dan thread target utuh
    (state asli ter-restore / hook terlepas / APC selesai).
12. ManualMap dengan section mapping, loader lock, shift image, dan clean
    data directories menghasilkan citra yang fungsional sama dengan jalur
    v1 (fixture test ll/mm tetap lulus), tanpa residu RWX.
13. SEH x86 dan TLS loader-owned terverifikasi dengan fixture khusus
    (exception tertangani, TLS thread lain ikut terisi) sebelum dinyatakan
    didukung.

---

## 8. Milestone

| Milestone | Isi | Output |
|---|---|---|
| M0 | Skeleton: CMake standalone, asmjit FetchContent, build Win32 & x64, spike codegen cross-arch | Build matrix hijau; keputusan kelayakan asmjit cross-arch |
| M1 | Fondasi: Result/Error, Handle, ntdll resolver, Process + arch detect + low-alloc, RemoteMemory, Snapshot | Unit test fondasi |
| M2 | Codegen core: traits x86/x64, module system, symbol, data embed, layout/protect, resolver PEB/export in-target | Codegen test x86/x64 |
| M3 | Eksekusi: BasicExecution, NtCreateThreadEx, ThreadHijack lengkap + reclaim aman | Integration test eksekusi |
| M4 | Injeksi: LoadLibraryX + seluruh tahap ManualMap + rollback; parser PE32/PE32+ | Integration test injeksi |
| M5 | Facade publik, options, dokumentasi | API `vein::inject` stabil |
| M6 | Hardening: stress test, failure-path test, dokumentasi akhir | Kriteria penerimaan terpenuhi |
| M7 | Metode injeksi loader: `LoadLibraryX` memanggil `LoadLibraryExW` dengan `load_flags`, `LdrLoadDll`; internal `LdrpLoadDll`/`LdrpLoadDllInternal` ter-gate | Integration test loader |
| M8 | Metode eksekusi tambahan: `QueueUserAPC`, `SetWindowsHookEx`, `KernelCallback`, `FakeVEH` — **ditunda** (WIP di branch `wip/m8-execution-methods`, lihat `docs/M8-NOTES.md`) | Integration test eksekusi baru |
| M9 | Fitur ManualMap tambahan: section mapping, loader lock, shift image, clean data directories, TLS loader-owned (jalur sukses + rollback), SEH x86, retry-safe release dan cleanup error-path - **selesai (M9.0-M9.8 + C1-C8 + audit follow-up)** | Integration test ManualMap lanjutan; x64/x86 ctest 7/7 |

---

## 9. Risiko & Mitigasi

| Risiko | Dampak | Mitigasi |
|---|---|---|
| asmjit tidak bisa emit arsitektur target dari host beda arch | Memblokir cross-bitness | Spike di M0; jika gagal, emit subset instruksi via assembler eksplisit per arch |
| Pattern scan `LdrpHandleTlsData` berubah antar build Windows | ManualMap gagal di tahap TLS | Scan di ntdll target + fallback manual + error tahap eksplisit |
| Keterbatasan pointer 32-bit host saat mengakses target x64 >4 GB | Fitur gagal senyap | Kebijakan alokasi low + validasi alamat + error `RemoteAddressOutOfRange` |
| Thread hijack mengganggu thread kritis | Target crash | Kriteria seleksi thread + rollback + verifikasi RIP/EIP sebelum free |
| Perbedaan model exception SEH x86 vs x64 | Exception x86 tidak punya `RUNTIME_FUNCTION` | Frame-based SEH diverifikasi fixture (M9.7); x64 tetap `RtlAddFunctionTable`; uji cross-arch x64→x86 |
| API internal ntdll (`LdrpLoadDll`, `LdrpLoadDllInternal`, `LdrpHandleTlsData`) berubah antar build Windows | RVA/signature salah → crash target | Resolusi simbol dari PDB target + validasi prologue in-target (fallback: tabel exact-build TimeDateStamp); fallback manual/error eksplisit; tidak pernah menebak alamat |
| Metode eksekusi non-thread (`SetWindowsHookEx`, `KernelCallback`, `FakeVEH`) bergantung GUI-thread / undocumented callback / exception terpicu | Hang, proses target mati, atau stub UAF | Prasyarat terverifikasi sebelum trigger; timeout + quarantine (tidak free) pada keraguan; uji terisolasi per metode |
| Clean data directories / shift image menyentuh citra setelah DllMain | Merusak IAT/tabel exception yang sudah terdaftar | Jalankan setelah Protect; jangan sentuh direktori yang masih direferensikan runtime; verifikasi fixture |
| Rollback TLS loader-owned setelah `LdrpHandleTlsData` berhasil | Dangling pointer di `PEB->Ldr`/`LdrpTlsList` atau double-free; `LdrpTlsList` bertambah satu node per injeksi | **Teratasi (M9 C2/C3)**: rollback lewat `LdrpReleaseTlsEntry` yang terverifikasi; bila rollback gate tidak tersedia, release ditolak tanpa unmap citra. `release_image` mencatat progres dan aman di-retry setelah kegagalan parsial |

---

## 10. Alur Kerja Branch

- `main`: kode legacy `Injector/` (baseline stabil, satu-satunya tempat kode
  legacy berada).
- `dev`: seluruh pekerjaan pengembangan Vein dan artefak AI agent (PRD, rencana,
  catatan agent) berada di branch ini. Kode legacy `Injector/` tidak di-carried
  di sini; rujuk branch `main` bila perlu.

## 11. Catatan Implementasi (M0, 2026-12-18)

- Skeleton CMake standalone + `asmjit` via FetchContent, build host x64 dan x86.
- Fondasi: `Result/Error`, `Handle`, resolver ntdll dinamis, `Process`,
  `RemoteMemory`, `vein::Image` berbasis parser PE (`pe/` in-house saat itu,
  kini `peview`), dan facade `vein::inject`.
- `pe/` di-hardening (bounds-check, guard iterator, fallback thunk/delay-import)
  dan ditambah `pe_load_config.hpp`. (Historis; `pe/` sudah dihapus dan diganti
  `peview`.)
- Engine injeksi (codegen + remote stub) menyusul pada milestone M2–M4; saat ini
  `vein::inject` mengembalikan `ErrorCode::Unsupported` setelah validasi.
- **Status v1 akhir (M6):** seluruh scope v1 selesai (M0–M6). Fitur post-v1
  FR-12 s.d. FR-14 (M7–M9) ditambahkan kemudian; lihat §4.12–§4.14.
- **Status M7 (loader variants):** `LoadLibraryX` memanggil
  `kernel32!LoadLibraryExW(path, NULL, Options::load_flags)` (bitmask
  `LoadLibraryFlag`, validasi bit tak dikenal → `InvalidArgument`;
  `InjectionType::LoadLibraryExW` terpisah dihapus) dan `LdrLoadDll`
  (UNICODE_STRING dibangun in-target, NTSTATUS via slot, base via result slot)
  terimplementasi di x86/x64 dengan case `loader` di
  `vein_manual_map_test`. `LdrpLoadDll`/`LdrpLoadDllInternal` sengaja
  `Unsupported` — entry point tidak diekspor dan resolver scan per-build
  (gate TimeDateStamp) belum ada; alamat tidak pernah ditebak. Bug x86
  yang diperbaiki selama M7: `UNICODE_STRING.Buffer` di +4 (bukan +8 x64).
  Audit timeout M7 juga memperbaiki hole pre-existing: jalur gagal
  `Timeout` pada LoadLibraryX/ManualMap kini men-leak path buffer/image/
  slot alih-alih free di bawah thread yang masih berjalan.
- **Status M8 (ditunda):** WIP `QueueUserAPC`/`SetWindowsHookEx` disimpan
  di branch `wip/m8-execution-methods` (commit `59d3c82`) dan **tidak**
  di-merge ke `dev`. Temuan utama: thread worker ntdll (`WrQueue`) alertable
  tetapi `LoadLibraryW` di dalam APC gagal `ERROR_INVALID_PARAMETER (87)`;
  auto-selection via `wait_reason` hanya heuristik, `Options::execution_thread_id`
  disiapkan sebagai jalur eksplisit. `KernelCallback`/`FakeVEH` tetap
  `Unsupported`. Detail dan checklist lanjutan: `docs/M8-NOTES.md`.

## 12. Catatan Implementasi (M1, 2026-12-18)

- Fondasi selesai dan terverifikasi di kedua build host (x64 dan x86): `Result/Error`
  (dengan field `stage`), RAII `Handle`, resolver ntdll dinamis, `Process` + deteksi
  arsitektur, `RemoteMemory` (termasuk kebijakan low-allocation <4 GiB), dan
  `ProcessesSnapshot` tervalidasi berbasis `NtQuerySystemInformation`.
- Typedef fungsi NT memakai `__stdcall` + `ULONG_PTR`/`SIZE_T` host-width agar host
  x86 tidak fast-fail akibat mismatch cleanup stack.
- Layout `SYSTEM_PROCESS_INFORMATION` dijaga `static_assert` (UniqueProcessId:
  80/x64, 68/x86; Threads: 256/x64, 184/x86; `Reserved1` = `LARGE_INTEGER[3]`).
- Unit test fondasi (`vein_foundation_test`) lulus di x64 dan x86.

## 13. Catatan Implementasi (M2, 2026-12-18)

- Codegen core selesai: `vein::codegen` dengan traits target (`TraitsX86`/`TraitsX64`),
  symbol typed FNV-1a, `Compiler` (asmjit `x86::Assembler` + `CodeHolder`, environment
  per target-arch), module system (`depends_on<...>`), embed data ke section `.data`,
  dan resolver in-target (`FindModuleByName` via PEB walk, `FindExport` via export
  directory + tag forwarder, `GetProcAddress`/`LoadLibraryW` wrapper).
- asmjit dibangun statis (`ASMJIT_STATIC=ON`) agar tidak ada dependensi `asmjit.dll`.
- Header asmjit 1.25 memakai `<asmjit/core.h>` + `<asmjit/x86.h>`; error memakai
  `asmjit::Error::kOk`; attach via `CodeHolder::attach()`.
- `vein_codegen_test` lulus di host x64 dan x86 (compile kedua target-arch dari kedua
  host). Shellcode resolver baru terverifikasi compile — eksekusi remote menyusul di M3.
- Koreksi risiko M2: offset LDR link-relative, offset export-directory yang benar,
  scale array (shift, bukan byte count), dan alokasi register x86 bebas REX (r8+ dilarang).

## 14a. Catatan Implementasi (M4, 2026-12-18)

- Injeksi selesai di kedua arch: `LoadLibraryX` dan `ManualMap` penuh
  (reloc DIR64/HIGHLOW, security cookie, import + delay-import walk, exception
  x64 `RtlAddFunctionTable`, TLS manual per-thread, `DllMain` dengan BOOL
  readback) via `vein::inject` + `RemoteExecutor::execute_injection`.
- Host-side staging membangun citra termap (*mapped image*, header di 0,
  section raw di VirtualAddress); semua pencarian memakai koordinat identitas
  `rva_to_mapped_offset`. Stub ManualMap mempertahankan IAT/TLS writable;
  `Protect` per-section dijalankan host setelah stub sukses.
- TLS (status historis M4): stub awalnya hanya menginstal blok di slot thread
  injeksi, menjalankan
  callback + `DllMain`, lalu membersihkan slot dan `HeapFree` sebelum return
  (slot yang tertinggal membuat loader membebaskan blok dua kali ->
  `0xC0000374`). Keterbatasan yang sama seperti legacy: TLS citra termap
  hanya dijamin selama injeksi itu sendiri pada saat M4. M9 menambahkan jalur
  loader-owned (`LdrpHandleTlsData`) yang digate PDB/prologue dengan fallback
  TLS manual; rollback memakai `LdrpReleaseTlsEntry` terverifikasi. Detail
  aktual dan batasan gate ada di `docs/M9.md`.
- Bug x86 yang diperbaiki selama M4:
  - Frame x86 `FindModuleByName`/`FindExport` menimpa callee-saved regs
    ter-push (`[ebp-4/-8]` = saved ebx/esi) dengan local -> locals digeser
    mulai `ebp-0x10`. Gejala: `ebx` berubah menjadi panjang nama modul.
  - `resolve_export` x86 ManualMap memakai `FindExport` mentah padahal
    `HeapAlloc`/`HeapFree` kernel32 x86 ter-forward ke NTDLL; `call`
    melompat ke string forwarder. Diganti `GetProcAddressModule` (sama
    seperti twin x64).
  - Fixture test mengekspor nama undecorated via `.def` (x86 stdcall
    `_name@N` merusak lookup `GetProcAddress("magic_value")`), dan fixture
    dipentaskan di samping exe test (`${CMAKE_BINARY_DIR}`), bukan
    `tests/Release`.
- `vein_manual_map_test` (ll/mm/mmf/cross) dan seluruh suite `ctest` lulus
  5/5 di host x64 maupun x86.

## 14b. Catatan Implementasi (M5, 2026-12-18)

- Facade publik distabilkan di `vein/vein.hpp` (satu include publik):
  `vein::inject` (overload PID dan `Process&`), `InjectionType`,
  `ExecutionType`, `Options`, `InjectionResult`, `Result<T>`/`Error`,
  `Image`, `Process`. Header publik tidak lagi mengikutsertakan header
  internal `vein/remote/engine.hpp` (pengguna facade tidak terpaksa menarik
  header codegen/engine ke TU mereka); deklarasi staging internal
  (`inject_load_library`/`inject_manual_map`) dipindah ke
  `src/injection_host.hpp` yang hanya di-include oleh `src/vein.cpp` dan
  `src/injection_host.cpp`.
- `Error::stage` dan `InjectionResult::stage` kini bertipe `MapStage`
  (bukan `uint32_t` mentah). Nilai mentah dari shellcode (`ExecutionOutcome::
  stage`) dikonversi sekali di host (`to_map_stage`); nilai tidak dikenal
  menjadi `MapStage::None`. Konvensi kontrak: sukses mengembalikan
  `InjectionResult` dengan `stage` akhir; gagal mengembalikan `Error` dengan
  `code` + `stage` + `nt_status` + `win32_error` terisi bila tersedia.
- `Options`: `flags` belum mendefinisikan bit apa pun di v1 — nilai non-zero
  ditolak facade dengan `ErrorCode::Unsupported` (gagal keras ketimbang
  diabaikan diam-diam); `timeout` negatif ditolak dengan
  `ErrorCode::InvalidArgument`. Keduanya diuji di `vein_manual_map_test`
  (`facade`).
- Perbaikan kecil: penugasan ganda `module_result` pada jalur sukses
  ManualMap dihapus (nilai BOOL `DllMain` dari result slot adalah yang
  terakhir dan sekarang satu-satunya).

## 14c. Catatan Implementasi (M6, 2026-12-18)

- Hardening selesai: `vein_hardening_test` baru (target CMake + `ctest`)
  menutupi kriteria penerimaan 4, 5, dan 8:
  - **Stress**: ManualMap berulang ke proses sendiri (default 100 iterasi;
    dapat diatur via argv). Terverifikasi 1000/1000 sukses di host x64 dan
    200/200 di host x86, dengan jumlah handle proses tidak bertambah
    (`GetProcessHandleCount` sebelum/sesudah sama — tidak ada leak handle
    per injeksi). Citra yang dimap dibebaskan test setelah tiap iterasi.
  - **Failure path**: pid 0, pid tidak ada, image kosong, image non-DLL
    (EXE), serta input PE terpotong (2/64/0x200 byte) dan korup (magic MZ
    dan signature PE) semuanya ditolak dengan `Result::err` tanpa crash.
    Catatan: truncasi ke `size/2` masih dapat ter-parse bila seluruh header
    dan section table muat di prefix yang dipertahankan — hanya kedalaman
    yang memotong header yang dijamin ditolak.
  - **Residu RWX**: setelah ManualMap sukses, seluruh halaman citra termap
    dipindai (`VirtualQuery`); tidak ada halaman `PAGE_EXECUTE_READWRITE`
    maupun `PAGE_EXECUTE_WRITECOPY`. Staging memang RWX, tetapi `Protect`
    host-side membalik tiap section ke proteksi loader sebelum return.
- Seluruh suite `ctest` kini 7/7 lulus di host x64 maupun x86.
- Kriteria penerimaan v1 (§7): 1–3 terverifikasi di M3/M4; 4, 5, 8 di M6
  ini; 6 di `vein_pe_test`; 7 di `vein_codegen_test`; 9 via `Error.stage` +
  `MapStage` (M5). Sisa pekerjaan lanjutan yang terdokumentasi: flag cloaking
  di `Options.flags` (saat ini ditolak bila non-zero).

## 14. Catatan Implementasi (M3, 2026-12-18)

- Execution engine selesai (`vein::remote`): context block RW ter-embed di stub
  (`RemoteExecutionContext<Traits>` dengan `static_assert` offset per-arch),
  `BasicExecutionModule` memanggil `routine(argument)` (kontrak stdcall),
  menulis `result` + TEB `LastErrorValue`, lalu `state=Finished` terakhir.
- `NtCreateThreadEntryModule` (thread-start ABI) dan `ThreadHijackEntryModule`
  (pushfq/pushfd + semua GP, `fxsave`/`fxrstor` pada scratch stack 512B yang
  di-realign secara eksplisit, `jmp [original_address]` setelah restore).
  XSAVE di-reserve untuk jalur XCR0-aware berikutnya; stub tidak menyentuh YMM.
- Deployment satu region kontigu: `.text` -> `PAGE_EXECUTE_READ`, `.data` ->
  `PAGE_READWRITE` (halaman terpisah). Build dua-pass deterministik
  (`Compiler::build_at_base`): ukur ukuran section, alokasi, rebuild
  ter-relokasi ke base remote; offset label diterjemahkan dari flattened ke
  region. Semua jalur gagal membebaskan region.
- `RemoteExecutor`: `NtCreateThreadEx` (tunggu thread selesai sebelum free)
  dan `ThreadHijack` (suspend kandidat yang Ready/Running dulu — snapshot
  KTHREAD_STATE — fallback ke thread lain; satu resume; verifikasi RIP/EIP
  sudah keluar dari region sebelum free). Timeout = region sengaja dibocorkan
  (thread mungkin masih mereferensikannya), terdokumentasi di header.
- `ThreadHijack` x86 host -> x64 target: `UnsupportedCrossBitness`
  (`NtCreateThreadEx` tetap didukung; x64 host tidak punya `CONTEXT.Rip`
  hanya pada compile x86 - dispatch runtime, bukan `if constexpr`).
- Bug ditemukan & diperbaiki selama M3:
  - offset ganda `data_page` pada patch/read context (`STATUS_INVALID_PARAMETER`).
  - stride `SYSTEM_THREAD_INFORMATION` x86 = 64, bukan 60 (kernel meng-pad ke
    8-byte alignment; terverifikasi empiris dari buffer live). Perbaikan di
    `src/process/snapshot.cpp`.
  - pemilihan korban hijack memakai `wait_reason` keliru (thread berputar
    terdeteksi `WrUserRequest`); kini berdasarkan `thread_state` snapshot.
- `vein_execution_test` (self-injection) lulus 4/4 di host x64 dan x86:
  NtCreateThreadEx, ThreadHijack, timeout.
