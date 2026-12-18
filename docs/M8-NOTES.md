# Catatan M8 (ditunda) — Metode eksekusi tambahan (FR-13)

**Status:** Ditunda. Tidak di-merge ke `dev`.
**WIP branch:** `wip/m8-execution-methods` (commit `59d3c82`).

## Yang sudah ada di WIP branch

- Nilai enum append-only: `ExecutionType` / `ExecutionMethod` 2–5
  (`QueueUserAPC`, `SetWindowsHookEx`, `KernelCallback`, `FakeVEH`).
- Thunk codegen baru di `include/vein/codegen/execution_modules.hpp`:
  - `ApcEntryModule` (ABI `VOID CALLBACK(ULONG_PTR)`, realign stack x64).
  - `HookEntryModule` (proc `WH_GETMESSAGE`, `ret 12` x86, guard byte
    reentrancy di `RemoteExecutionContext`, offset x64 `0x3C` / x86 `0x28`).
- Runner di `src/remote/engine.cpp`: `run_apc` (queue ke thread target,
  poll `Finished`, verifikasi thread keluar dari stub via `wait_left_region`)
  dan `run_hook` (probe message queue via `PostThreadMessageW`, pasang hook
  thread-specific `WH_GETMESSAGE`, post `WM_NULL`, `UnhookWindowsHookEx`
  sebelum free, verifikasi keluar stub).
- `Options::execution_thread_id` (0 = auto) untuk memilih thread target
  eksplisit pada `QueueUserAPC` / `SetWindowsHookEx`.
- `KernelCallback` dan `FakeVEH` ditolak eksplisit dengan
  `ErrorCode::Unsupported` (tidak ada alamat/struct undocumented yang ditebak).
- Guard cross-bitness: metode selain `NtCreateThreadEx` dari host x86 ke
  target x64 → `UnsupportedCrossBitness`.
- Integration test self-process (`tests/execution_test.cpp` dan case `alt`
  di `tests/manual_map_test.cpp`) sempat lulus x64 dan x86 sebelum tambahan
  test cross-process. **Belum diuji ulang setelah test cross-process
  ditambahkan ke WIP branch.**

## Temuan penting (root cause)

1. **Thread worker ntdll ikut terpilih sebagai target APC.**
   Proses sederhana (termasuk test EXE) punya beberapa thread worker milik
   ntdll (start address `ntdll+0x24990`, mirip `TppWorkerThread`, biasanya 3
   thread) dengan `thread_state = Waiting (5)` dan `wait_reason = WrQueue
   (15)`. Thread ini alertable sehingga APC benar-benar berjalan di sana,
   tetapi `LoadLibraryW` di dalam APC pada thread tersebut gagal dengan
   `ERROR_INVALID_PARAMETER (87)`.
   - Dibuktikan dengan `QueueUserAPC` mentah + fungsi C++ biasa yang memanggil
     `LoadLibraryW(L"C:\\Windows\\System32\\version.dll")`: gagal 87 di thread
     worker, sukses di thread `SleepEx` buatan test.
   - Jadi ini bukan bug resolver/`LoadLibraryModule` Vein; `LoadLibraryW`
     memang menolak konteks thread worker tersebut.

2. **Filter start-address tidak portabel.**
   `NtQueryInformationThread(ThreadQuerySetWin32StartAddress=9)` berhasil di
   x64, tetapi di host x86 (WOW64) mengembalikan
   `STATUS_INFO_LENGTH_MISMATCH (0xC0000004)` sehingga filter start-address
   tidak bisa dipakai di x86.

3. **Proxy wait_reason hanya heuristik.**
   `ProcessesSnapshot` tidak menyimpan bit alertable per-thread, tetapi
   `wait_reason` berguna: `SleepEx` → `WrDelayExecution (4)`,
   `WaitForSingleObjectEx` → `WrUserRequest (6)`, worker factory →
   `WrQueue (15)`. `run_apc` di WIP mengurutkan kandidat: (0) Waiting +
   wr 4/6, (1) Waiting selain wr 15, (2) Waiting apa pun, (3) thread lain.
   Masalah: `GetMessage` juga bisa `WrUserRequest` padahal bukan alertable,
   sehingga auto-selection tetap tidak deterministik untuk semua proses.
   `Options::execution_thread_id` adalah jalur yang dapat diandalkan.

## Sisa pekerjaan sebelum M8 bisa selesai

- [ ] Selesaikan/verifikasi test cross-process (helper mode di
      `vein_manual_map_test.exe helper <tidfile>`) untuk APC dan hook.
      Pertanyaan terbuka: `SetWindowsHookExW(..., hMod = NULL, tid)` untuk
      thread di proses lain — apakah diterima Windows atau perlu strategi
      lain; helper test ini yang akan menjawabnya.
- [ ] Putuskan kontrak auto-selection `QueueUserAPC` (dokumentasikan bahwa
      target alertable sebaiknya dipilih eksplisit via
      `Options::execution_thread_id`; pertimbangkan error eksplisit jika
      auto tidak menemukan kandidat yang meyakinkan).
- [ ] Uji `QueueUserAPC`/`SetWindowsHookEx` dengan `InjectionType::ManualMap`
      (DllMain + TLS pada thread APC/hook).
- [ ] Audit timeout/UAF: APC yang di-queue ke thread non-alertable tidak bisa
      dibatalkan → region di-leak dan didokumentasikan; pastikan hook selalu
      di-unhook sebelum free dan `wait_left_region` memverifikasi.
- [ ] `KernelCallback` / `FakeVEH`: tetap `Unsupported`. Jika nanti
      diimplementasikan, wajib validasi resolusi per-build / trigger exception
      terisolasi sesuai PRD FR-13.
- [ ] Update README + PRD status + test full `ctest` x64/x86 sebelum merge.

## Cara melanjutkan

```powershell
git switch wip/m8-execution-methods
# atau cherry-pick 59d3c82 ke branch kerja baru
```
