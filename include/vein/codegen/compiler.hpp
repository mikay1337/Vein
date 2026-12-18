#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <asmjit/core.h>
#include <asmjit/x86.h>

#include "vein/codegen/symbol.hpp"
#include "vein/codegen/traits.hpp"
#include "vein/core/result.hpp"

namespace vein::codegen
{

template <class... Ts>
struct depends_on
{
};

// ---------------------------------------------------------------------------
// Flat result of a finished build: page-separated code/data image plus the
// offsets of every registered symbol, relative to the image base.
// ---------------------------------------------------------------------------
struct BuiltShellcode
{
  std::vector<std::uint8_t> code{};  // RX pages
  std::vector<std::uint8_t> data{};  // RW pages
  std::uint32_t code_size{0};
  std::uint32_t data_size{0};
  std::map<SymbolId, std::uint32_t> symbols{};  // offset from image base
  std::map<std::string, std::uint32_t> named_symbols{};
  std::uint32_t entry_offset{0};

  [[nodiscard]] auto symbol_offset(SymbolId id) const noexcept -> std::optional<std::uint32_t>
  {
    const auto it = symbols.find(id);
    return it == symbols.end() ? std::nullopt : std::optional<std::uint32_t>(it->second);
  }
};

// ---------------------------------------------------------------------------
// Holds the CodeHolder, the .text/.data sections and the symbol table.
// The asmjit environment is built for the *target* architecture, never the
// host, so one host build emits both x86 and x64 shellcode.
// ---------------------------------------------------------------------------
template <class Traits>
class Compiler
{
 public:
  using TraitsType = Traits;
  using Assembler = asmjit::x86::Assembler;

  Compiler()
  {
    // asmjit 1.25: attach happens via CodeHolder::attach() AFTER init().
    // The assembler member is constructed unattached (default nullptr) and
    // only joined here once the holder environment exists.
    asmjit::Environment env{Traits::asmjit_arch()};
    holder_.init(env);
    holder_.set_error_handler(&error_handler_);
    holder_.new_section(asmjit::Out(data_section_), ".data", SIZE_MAX, asmjit::SectionFlags::kNone, 0x1000);
    text_section_ = holder_.text_section();
    holder_.attach(&assembler_);
    assembler_.section(text_section_);
  }

  // Error handler that records instead of throwing (Result error model).
  struct ErrorHandler final : asmjit::ErrorHandler
  {
    asmjit::Error error{asmjit::Error::kOk};
    std::string message{};

    void handle_error(asmjit::Error err, const char* msg, asmjit::BaseEmitter*) override
    {
      if (error == asmjit::Error::kOk)
      {
        error = err;
        message = msg != nullptr ? msg
                                 : ("asmjit error " + std::to_string(static_cast<std::uint32_t>(err)));
      }
    }
  };

  [[nodiscard]] auto assembler() noexcept -> Assembler& { return assembler_; }
  [[nodiscard]] auto holder() noexcept -> asmjit::CodeHolder& { return holder_; }
  [[nodiscard]] auto error() const noexcept -> const ErrorHandler& { return error_handler_; }

  [[nodiscard]] auto has_error() const noexcept -> bool
  {
    return error_handler_.error != asmjit::Error::kOk;
  }

  // --- labels / symbols -----------------------------------------------------
  template <std::size_t N>
  [[nodiscard]] auto new_label(const Symbol<N>& symbol) -> asmjit::Label
  {
    auto label = assembler_.new_label();
    register_symbol(symbol.value(), symbol.text(), label);
    return label;
  }

  [[nodiscard]] auto new_label() -> asmjit::Label { return assembler_.new_label(); }

  template <std::size_t N>
  auto bind(const Symbol<N>& symbol) -> void
  {
    assembler_.bind(new_label(symbol));
  }

  auto bind(asmjit::Label label) -> void { assembler_.bind(label); }

  template <std::size_t N>
  [[nodiscard]] auto get_symbol(const Symbol<N>& symbol) const -> std::optional<asmjit::Label>
  {
    const auto it = symbols_.find(symbol.value());
    return it == symbols_.end() ? std::nullopt : std::optional<asmjit::Label>(it->second);
  }

  [[nodiscard]] auto offset_of(asmjit::Label label) const noexcept -> std::uint64_t
  {
    return holder_.label_offset_from_base(label);
  }

  // Registers a label under a SymbolId/name without binding it (data labels
  // created via embed_data are bound immediately; this is for lookup only).
  void register_symbol_public(SymbolId id, std::string_view name, asmjit::Label label)
  {
    register_symbol(id, name, label);
  }

  template <std::size_t N>
  [[nodiscard]] auto offset_of(const Symbol<N>& symbol) const -> std::uint64_t
  {
    const auto label = get_symbol(symbol);
    return label ? holder_.label_offset_from_base(*label) : 0;
  }

  // --- data embedding -------------------------------------------------------
  // Embeds bytes into the .data section and returns a label to them.
  // Currying equivalent of the legacy `alloc_data`: the assembler cursor is
  // parked while the data section is written, then restored.
  [[nodiscard]] auto embed_data(const void* data, std::size_t size) -> asmjit::Label
  {
    if (size == 0)
      return assembler_.new_label();
    auto* prev_section = assembler_.current_section();
    assembler_.section(data_section_);
    auto label = assembler_.new_label();
    assembler_.bind(label);
    if (data != nullptr)
      assembler_.embed(data, size);
    else
      assembler_.embed_uint8(0, static_cast<std::uint32_t>(size));
    assembler_.align(asmjit::AlignMode::kData, static_cast<std::uint32_t>(Traits::pointer_size));
    assembler_.section(prev_section != nullptr ? prev_section : text_section_);
    return label;
  }

  template <class T>
  [[nodiscard]] auto embed_data(const T& value) -> asmjit::Label
  {
    return embed_data(&value, sizeof(T));
  }

  template <std::size_t N>
  [[nodiscard]] auto embed_data(const Symbol<N>& symbol, const void* data, std::size_t size) -> asmjit::Label
  {
    auto label = embed_data(data, size);
    register_symbol(symbol.value(), symbol.text(), label);
    return label;
  }

  // --- modules --------------------------------------------------------------
  // Emits a module type once (deduplicated by symbol id). Modules declare
  // `using requirements = depends_on<Deps...>` and
  // `static asmjit::Label emit(Compiler<Traits>&)`.
  template <class Module>
  auto emit_module() -> asmjit::Label
  {
    if (const auto existing = get_symbol(Module::symbol))
      return *existing;
    if constexpr (requires { typename Module::requirements; })
    {
      emit_requirements(typename Module::requirements{});
    }
    auto label = Module::emit(*this);
    register_symbol(Module::symbol.value(), Module::symbol.text(), label);
    assembler_.align(asmjit::AlignMode::kData, 16);
    return label;
  }

  // --- finalize -------------------------------------------------------------
  auto finalize() -> Result<BuiltShellcode>
  {
    if (has_error())
    {
      return Result<BuiltShellcode>::err(ErrorCode::InternalError,
                                         "asmjit error: " + error_handler_.message);
    }

    const asmjit::Error flatten_err = holder_.flatten();
    if (flatten_err != asmjit::Error::kOk || has_error())
    {
      return Result<BuiltShellcode>::err(ErrorCode::InternalError,
                                         "asmjit flatten failed: " +
                                             std::to_string(static_cast<std::uint32_t>(flatten_err)));
    }
    if (holder_.has_unresolved_fixups())
    {
      (void)holder_.resolve_cross_section_fixups();
      if (holder_.has_unresolved_fixups())
        return Result<BuiltShellcode>::err(ErrorCode::InternalError, "unresolved shellcode fixups remain");
    }

    const std::uint64_t total = holder_.code_size();
    if (total == 0 || total > 0xFFFFFFFFull)
      return Result<BuiltShellcode>::err(ErrorCode::InternalError, "invalid shellcode size");

    // asmjit requires relocate_to_base() before copy_flattened_data(): it
    // materializes the address table and patches label references. Base 1
    // is a small nonzero anchor; the remote deployer rebases the image by
    // writing the real base (labels resolve through this table).
    const asmjit::Error reloc_err = holder_.relocate_to_base(1);
    if (reloc_err != asmjit::Error::kOk)
      return Result<BuiltShellcode>::err(ErrorCode::InternalError, "relocate_to_base failed");

    BuiltShellcode built{};
    built.code.resize(static_cast<std::size_t>(total));
    const asmjit::Error copy_err = holder_.copy_flattened_data(built.code.data(), built.code.size());
    if (copy_err != asmjit::Error::kOk)
      return Result<BuiltShellcode>::err(ErrorCode::InternalError, "copy_flattened_data failed");

    // Symbol offsets are relative to the image base (base == 0 here; the
    // remote writer relocates the image to its final base).
    for (const auto& [id, label] : symbols_)
      built.symbols[id] = static_cast<std::uint32_t>(holder_.label_offset_from_base(label));
    for (const auto& [name, label] : named_symbols_)
      built.named_symbols[name] = static_cast<std::uint32_t>(holder_.label_offset_from_base(label));
    built.code_size = static_cast<std::uint32_t>(total);
    built.data_size = built.code_size;  // flattened image mixes code+data; split at deploy time
    return Result<BuiltShellcode>::ok(std::move(built));
  }

  // Relocates the flattened image to a concrete base. Call after finalize()
  // on the holder copy when needed; remote deployment rebases by writing the
  // base into RIP-relative fixups via relocate_to_base (see builder).
  auto relocate_to_base(std::uint64_t base) -> Result<void>
  {
    const asmjit::Error err = holder_.relocate_to_base(base);
    if (err != asmjit::Error::kOk)
      return Result<void>::err(ErrorCode::InternalError, "relocate_to_base failed");
    return Result<void>::ok();
  }

  // Materializes the section layout at a concrete base and copies the text
  // (.text) and data (.data) sections into separate page-sized buffers.
  // Section order follows Compiler construction: text first, data second.
  // After a successful call the holder must not be emitted to again.
  auto build_at_base(std::uint64_t base) -> Result<BuiltShellcode>
  {
    if (has_error())
      return Result<BuiltShellcode>::err(ErrorCode::InternalError,
                                          "asmjit error: " + error_handler_.message);

    const asmjit::Error flatten_err = holder_.flatten();
    if (flatten_err != asmjit::Error::kOk || has_error())
      return Result<BuiltShellcode>::err(ErrorCode::InternalError,
                                          "asmjit flatten failed: " +
                                              std::to_string(static_cast<std::uint32_t>(flatten_err)));
    if (holder_.has_unresolved_fixups())
    {
      (void)holder_.resolve_cross_section_fixups();
      if (holder_.has_unresolved_fixups())
        return Result<BuiltShellcode>::err(ErrorCode::InternalError, "unresolved shellcode fixups remain");
    }

    const asmjit::Error reloc_err = holder_.relocate_to_base(base);
    if (reloc_err != asmjit::Error::kOk)
      return Result<BuiltShellcode>::err(ErrorCode::InternalError, "relocate_to_base failed");

    BuiltShellcode built{};
    const auto sections = holder_.sections();
    if (sections.size() < 2)
      return Result<BuiltShellcode>::err(ErrorCode::InternalError, "shellcode section layout incomplete");

    // Copy through one flattened snapshot so cross-section fixups and label
    // materialization from relocate_to_base are reflected verbatim.
    const std::uint64_t total = holder_.code_size();
    if (total > 0xFFFFFFFFull)
      return Result<BuiltShellcode>::err(ErrorCode::InternalError, "invalid shellcode size");
    std::vector<std::uint8_t> flat(static_cast<std::size_t>(total));
    if (holder_.copy_flattened_data(flat.data(), flat.size()) != asmjit::Error::kOk)
      return Result<BuiltShellcode>::err(ErrorCode::InternalError, "copy_flattened_data failed");

    auto copy_section = [&](asmjit::Section* section, std::vector<std::uint8_t>& out) -> bool {
      const std::uint64_t size = section->real_size();
      if (size > 0xFFFFFFFFull)
        return false;
      out.assign(static_cast<std::size_t>(size), 0);
      if (size == 0)
        return true;
      const std::uint64_t offset = section->offset();
      if (offset + size > flat.size())
        return false;
      for (std::uint64_t i = 0; i < size; ++i)
        out[static_cast<std::size_t>(i)] = flat[static_cast<std::size_t>(offset + i)];
      return true;
    };

    if (!copy_section(sections[0], built.code))
      return Result<BuiltShellcode>::err(ErrorCode::InternalError, "failed to copy shellcode .text section");
    if (!copy_section(sections[1], built.data))
      return Result<BuiltShellcode>::err(ErrorCode::InternalError, "failed to copy shellcode .data section");
    built.code_size = static_cast<std::uint32_t>(built.code.size());
    built.data_size = static_cast<std::uint32_t>(built.data.size());
    for (const auto& [id, label] : symbols_)
      built.symbols[id] = static_cast<std::uint32_t>(holder_.label_offset_from_base(label));
    for (const auto& [name, label] : named_symbols_)
      built.named_symbols[name] = static_cast<std::uint32_t>(holder_.label_offset_from_base(label));
    return Result<BuiltShellcode>::ok(std::move(built));
  }

 private:
  void register_symbol(SymbolId id, std::string_view name, asmjit::Label label)
  {
    symbols_[id] = label;
    named_symbols_[std::string(name)] = label;
  }

  template <class... Deps>
  void emit_requirements(depends_on<Deps...>)
  {
    (emit_module<Deps>(), ...);
  }

  asmjit::CodeHolder holder_{};
  Assembler assembler_{};  // unattached; holder_.attach() in the ctor
  asmjit::Section* text_section_{nullptr};
  asmjit::Section* data_section_{nullptr};
  ErrorHandler error_handler_{};
  std::map<SymbolId, asmjit::Label> symbols_{};
  std::map<std::string, asmjit::Label> named_symbols_{};
};

}  // namespace vein::codegen
