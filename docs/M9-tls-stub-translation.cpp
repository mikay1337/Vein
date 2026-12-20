// M9 documentation artifact - NOT a test, NOT production code.
//
// This is the C++ transcription of the ManualMap TLS stub that was requested
// while designing the loader-owned TLS path. It reflects the M9.6 revision of
// include/vein/codegen/mm_module/tls_module.hpp; the shipped module has since
// gained the M9 C3 rollback hook (LDRP_TLS_ENTRY.ModuleEntry is kept when a
// verified LdrpReleaseTlsEntry is published), so treat this listing as design
// documentation, not as the current implementation.
//
// Originally left untracked as Injector/test/module_tests.cpp (M9 P3-5).
// Kept here so the work is preserved and the tree is clean.
//
// ===========================================================================
// Transkripsi C++ dari include/vein/codegen/mm_module/tls_module.hpp
// (MmTlsModule<Traits>::emit). Ini bukan kode produksi: tujuan utamanya
// memetakan setiap blok asm ke satu blok C++ yang bisa dibaca.
// ===========================================================================
#pragma once
#include <cstdint>
#include <cstring>
#include <Windows.h>   // hanya untuk NTSTATUS/HeapAlloc di sisi dokumentasi

namespace mm_translation
{

// --- Layout yang dipakai stub (bukan header SDK) ---------------------------
// IMAGE_TLS_DIRECTORY: offset field bergantung arsitektur.
template <bool IsX64>
struct TlsDir;

template <>
struct TlsDir<true>
{
  std::uint64_t start_raw;    // +0x00
  std::uint64_t end_raw;      // +0x08
  std::uint64_t address_index;// +0x10
  std::uint64_t callbacks;    // +0x18
  std::uint32_t size_zero;    // +0x20
};

template <>
struct TlsDir<false>
{
  std::uint32_t start_raw;    // +0x00
  std::uint32_t end_raw;      // +0x04
  std::uint32_t address_index;// +0x08
  std::uint32_t callbacks;    // +0x0C
  std::uint32_t size_zero;    // +0x10
};

// Subset ManualMapRequest yang dipakai stage ini (nama field = Req::*).
template <bool IsX64>
struct Request
{
  using Ptr = std::conditional_t<IsX64, std::uint64_t, std::uint32_t>;

  Ptr image_base;
  Ptr delta;
  std::uint32_t image_size;
  std::uint32_t tls_rva;
  std::uint32_t tls_size;

  // jalur loader-owned (host yang mengisi; 0 = gate tidak cocok)
  Ptr loader_entry;        // dummy LDR_DATA_TABLE_ENTRY
  Ptr loader_aux_base;
  Ptr loader_gate;         // &LdrpHandleTlsData di ntdll
  Ptr loader_tls_list;     // &LdrpTlsList
  Ptr loader_ntdll_base;
  Ptr loader_ntdll_size;
  Ptr loader_prologue;     // 8 byte (x64) / 4 byte (x86) prolog terverifikasi
  Ptr loader_state_slot;   // host-owned: != 0 -> loader_tls_owned

  // publish ke cleanup stage
  Ptr tls_block;
  Ptr tls_index;
};

template <bool IsX64>
struct Traits
{
  static constexpr bool is_x64 = IsX64;
  static constexpr std::uint32_t pointer_size = IsX64 ? 8 : 4;
  // TEB.Self dan TEB.ThreadLocalStoragePointer
  static constexpr std::uint32_t teb_self_offset = IsX64 ? 0x30 : 0x18;
  static constexpr std::uint32_t teb_tls_pointer_offset = IsX64 ? 0x58 : 0x2C;
  // LDRP_TLS_ENTRY.ModuleEntry (x64: +0x38)
  static constexpr std::uint32_t tls_entry_module_offset = IsX64 ? 0x38 : 0x10;
  // IMAGE_TLS_DIRECTORY.AddressOfIndex / AddressOfCallBacks
  static constexpr std::uint32_t tls_dir_address_index = IsX64 ? 0x10 : 0x08;
  static constexpr std::uint32_t tls_dir_callbacks = IsX64 ? 0x18 : 0x0C;
};

// ---------------------------------------------------------------------------
// TEB access. ThreadLocalStoragePointer adalah POINTER ke array PVOID[64],
// bukan array inline: harus di-dereference dulu (mm::load_teb_self).
// ---------------------------------------------------------------------------
template <bool IsX64>
inline auto teb_self() -> std::uint8_t*
{
  std::uint8_t* teb = nullptr;
  if constexpr (IsX64)
    teb = reinterpret_cast<std::uint8_t*>(__readgsqword(0x30));
  else
    teb = reinterpret_cast<std::uint8_t*>(__readfsdword(0x18));
  return teb;
}

template <bool IsX64>
inline auto tls_slots() -> void**
{
  auto* teb = teb_self<IsX64>();
  return *reinterpret_cast<void***>(teb + Traits<IsX64>::teb_tls_pointer_offset);
}

// ---------------------------------------------------------------------------
// Stage TLS. Kontrak composer: &ManualMapRequest di argumen, return image_base
// atau 0. `fail_with(NTSTATUS)` di asm = tulis status ke context/status slot,
// return 0, dan LEWATI blok publish. Di sini diwakili `return 0`.
// ---------------------------------------------------------------------------
template <bool IsX64>
inline auto mm_tls_stage(Request<IsX64>& req) -> std::uintptr_t
{
  using T = Traits<IsX64>;
  using Ptr = typename Request<IsX64>::Ptr;
  using Dir = TlsDir<IsX64>;

  // Lokal yang di asm tinggal di frame (rbp-0x90 dst). Di sini variabel biasa.
  void*  block = nullptr;                 // -0x90 / -0x38
  std::uint32_t idx = 0;                  // -0x70 / -0x28
  Dir*   dir   = nullptr;                 // -0x88 / -0x34
  std::size_t templ_size = 0;             // -0x1B0 / -0x6C
  std::size_t total      = 0;             // -0x1B8 / -0x68
  void** cb_cursor = nullptr;             // -0x80 / -0x30

  // ---- Bagian 0: skip cepat ---------------------------------------------
  //   block = 0; idx = 0;  if (req.tls_rva == 0) goto tls_done;
  // (block/idx sudah nullptr/0; jalur loader juga berakhir 0/0)
  if (req.tls_rva == 0)
    goto tls_done;

  // ---- Bagian 1: jalur loader-owned -------------------------------------
  {
    // 1a. gate in-target (host sudah memverifikasi build; ini verifikasi
    //     ulang di alamat runtime).
    Ptr entry = req.loader_entry;
    Ptr gate  = req.loader_gate;
    Ptr list  = req.loader_tls_list;
    Ptr ntb   = req.loader_ntdll_base;

    if (!entry || !gate || !list || !ntb)
      goto manual_tls;
    if (gate < ntb || gate >= ntb + req.loader_ntdll_size)
      goto manual_tls;

    if constexpr (IsX64)
    {
      // cmp [gate], <8 byte prolog>
      if (*reinterpret_cast<std::uint64_t*>(gate) != req.loader_prologue)
        goto manual_tls;
    }
    else
    {
      // x86: hanya 4 byte — `push imm32` di prolog direlokasi di memori.
      if (*reinterpret_cast<std::uint32_t*>(gate) != req.loader_prologue)
        goto manual_tls;
    }

    // 1b. Panggil handler. Ia mengalokasi blok TLS, menulis _tls_index,
    //     memasang blok di TEB thread INI, dan meng-append LDRP_TLS_ENTRY ke
    //     LdrpTlsList. Ia TIDAK menjalankan callback.
    //     Return 0 baik sukses maupun early-exit -> sukses dibuktikan (1c).
    using HandleTlsDataFn = NTSTATUS(__stdcall*)(void* /*LDR_DATA_TABLE_ENTRY*/);
    auto handle_tls = reinterpret_cast<HandleTlsDataFn>(gate);
    const NTSTATUS status = handle_tls(reinterpret_cast<void*>(entry));
    if (status < 0)              // asm: test eax,eax; js loader_fail
      goto loader_fail;

    // 1c. Telusuri LdrpTlsList mencari node yang ModuleEntry == dummy.
    {
      auto* sentinel = reinterpret_cast<std::uint8_t*>(list);
      auto* node = *reinterpret_cast<std::uint8_t**>(sentinel);  // Flink
      for (;;)
      {
        if (node == nullptr || node == sentinel)  // tidak ada node milik kita
          goto loader_fail;
        if (*reinterpret_cast<Ptr*>(node + T::tls_entry_module_offset) == entry)
          break;
        node = *reinterpret_cast<std::uint8_t**>(node);          // Flink
      }
      // Detach: node tetap hidup (menyimpan index + salinan TLS dir) agar
      // thread BARU tetap dapat blok TLS; hanya pointer ke dummy yang dibuang
      // karena host segera membebaskan halaman itu.
      *reinterpret_cast<Ptr*>(node + T::tls_entry_module_offset) = 0;
    }

    // 1d. Beri tahu host: image harus resident (release_image akan menolak).
    if (req.loader_state_slot != 0)
      *reinterpret_cast<Ptr*>(req.loader_state_slot) = 1;

    // 1e. Loader tidak menjalankan callback -> jalankan sendiri.
    //     (base, DLL_PROCESS_ATTACH, nullptr)
    dir = reinterpret_cast<Dir*>(req.image_base + req.tls_rva);
    cb_cursor = reinterpret_cast<void**>(dir->callbacks);
    for (; cb_cursor != nullptr && *cb_cursor != nullptr; ++cb_cursor)
    {
      using TlsCallback = void(__stdcall*)(void*, std::uint32_t, void*);
      reinterpret_cast<TlsCallback>(*cb_cursor)(
          reinterpret_cast<void*>(req.image_base),
          1u,      // DLL_PROCESS_ATTACH
          nullptr);
    }
    goto tls_done;
  }

  // ---- Bagian 2: jalur manual (fallback) --------------------------------
manual_tls:
  {
    dir = reinterpret_cast<Dir*>(req.image_base + req.tls_rva);

    // templ = End - Start ; total = templ + SizeOfZeroFill
    templ_size = static_cast<std::size_t>(dir->end_raw - dir->start_raw);
    total      = templ_size + dir->size_zero;
    block      = nullptr;

    if (total != 0)
    {
      // heap = GetProcessHeap(); block = HeapAlloc(heap, 0, total)
      // CATATAN: flags = 0 (bukan HEAP_ZERO_MEMORY) -> SizeOfZeroFill TIDAK
      // dinolkan, persis seperti asm-nya.
      HANDLE heap = ::GetProcessHeap();
      block = ::HeapAlloc(heap, 0, total);
      if (block == nullptr)          // asm: je tls_fail
        goto tls_fail;

      // memcpy(block, Start, templ) -> rep movsb (cld; F3 A4)
      std::memcpy(block, reinterpret_cast<void*>(dir->start_raw), templ_size);
    }

    // Cari slot bebas pertama TEB.ThreadLocalStoragePointer[0..63].
    {
      void** slots = tls_slots<IsX64>();
      for (idx = 0; idx < 64; ++idx)
        if (slots[idx] == nullptr)
          break;
      if (idx == 64)                 // asm: jae slot_fail
        goto tls_fail;

      // *AddressOfIndex = idx ; slots[idx] = block
      *reinterpret_cast<std::uint32_t*>(dir->address_index) = idx;
      slots[idx] = block;
    }

    // Callback: cb(base, DLL_PROCESS_ATTACH, nullptr) sampai entri NULL.
    cb_cursor = reinterpret_cast<void**>(dir->callbacks);
    for (; cb_cursor != nullptr && *cb_cursor != nullptr; ++cb_cursor)
    {
      using TlsCallback = void(__stdcall*)(void*, std::uint32_t, void*);
      reinterpret_cast<TlsCallback>(*cb_cursor)(
          reinterpret_cast<void*>(req.image_base), 1u, nullptr);
    }
    goto tls_done;
  }

loader_fail:
  // asm: `loader_fail: jmp manual_tls` (identik secara perilaku).
  goto manual_tls;

tls_fail:
  // asm: frame.fail_with(0xC0000184) -> status ke context/status slot,
  // return 0, dan LEWATI publish. Publish hanya terjadi di tls_done.
  return 0;

tls_done:
  // Publish state manual ke request. Jalur loader-owned menulis 0/0 sehingga
  // MmTlsCleanupModule tidak menyentuh node loader.
  req.tls_block = static_cast<Ptr>(reinterpret_cast<std::uintptr_t>(block));
  req.tls_index = static_cast<Ptr>(idx);
  return req.image_base;
}

}  // namespace mm_translation