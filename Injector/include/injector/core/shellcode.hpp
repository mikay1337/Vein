#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <ranges>
#include <string_view>
#include <utility>
#include <vector>

#include "InsomniaCore/nt/api.hpp"
#include "shellcode_compiler.hpp"

namespace insomnia::injector
{
  class Shellcode
  {
   public:
    Shellcode() = default;
    Shellcode(const Shellcode&) = delete;
    auto operator=(const Shellcode&) -> Shellcode& = delete;
    auto operator=(Shellcode&& other) noexcept -> Shellcode&
    {
      std::swap(process_, other.process_);
      std::swap(buffer_, other.buffer_);
      std::swap(symbols_, other.symbols_);
      return *this;
    }

    template <typename T = void*>
    [[nodiscard]] auto symbol_address(SymbolType sym_id) -> T
    {
      auto it = std::ranges::find_if(symbols_, [&sym_id](const auto& sym) { return sym.first == sym_id; });
      return it != symbols_.end() ? (T)it->second : nullptr;
    }

    template <SymbolID id, typename T = void*>
    [[nodiscard]] auto symbol_address() -> T
    {
      return symbol_address<T>(id);
    }

    template <typename T>
    auto symbol_address() -> typename T::Sig::FuncPtr
    {
      return symbol_address<typename T::Sig::FuncPtr>(T::id());
    }

    template<typename T = void*>
    auto entry_point() -> T
    {
      return (T)entry_point_;
    }

    [[nodiscard]] auto base_address() const -> void*
    {
      return buffer_;
    }
    [[nodiscard]] auto size() const -> std::size_t
    {
      return size_;
    }

    ~Shellcode()
    {
      if (buffer_ != nullptr)
      {
        nt::api::virtual_free_ex(process_, buffer_, 0, MEM_RELEASE);
      }
    }

    template <class Module, typename Context>
    static auto build(HANDLE hProcess, Context& module_ctx) -> std::unique_ptr<Shellcode>
    {
      ShellcodeContext shellcode_ctx{};
      ShellcodeCompiler shellcode_compiler(&shellcode_ctx);
      shellcode_compiler.emit_module<Module>(module_ctx);
      shellcode_compiler.finalize();
      shellcode_ctx.code_.flatten();
      shellcode_ctx.code_.resolve_cross_section_fixups();

      const auto codeSize = shellcode_ctx.code_.code_size();
      auto* buffer = nt::api::virtual_alloc_ex(hProcess, nullptr, codeSize, MEM_RESERVE | MEM_COMMIT,
                                               PAGE_EXECUTE_READWRITE);

      if (buffer == nullptr)
        return nullptr;
      auto shellcode = std::make_unique<Shellcode>();
      shellcode->buffer_ = buffer;
      shellcode_ctx.code_.relocate_to_base(std::uintptr_t(shellcode->buffer_));
      shellcode->process_ = hProcess;
      shellcode->size_ = codeSize;
      shellcode->symbols_ =
          shellcode_ctx.global_symbols_ |
          std::ranges::views::transform(
              [&, base_address = reinterpret_cast<std::uintptr_t>(shellcode->buffer_)](const auto& pair)
              {
                return std::make_pair(
                    pair.first, reinterpret_cast<void*>(
                                    base_address + shellcode_ctx.code_.label_offset_from_base(pair.second)));
              }) |
          std::ranges::to<std::map<SymbolType, void*>>();
      shellcode->entry_point_ = shellcode->symbol_address(Module::id());

      std::vector<std::uint8_t> temp_buffer(codeSize);
      shellcode_ctx.code_.copy_flattened_data(temp_buffer.data(), codeSize);
      nt::api::write_process_memory(hProcess, shellcode->buffer_, temp_buffer.data(), codeSize, nullptr);

      return shellcode;
    }
    // static auto build(HANDLE hProcess, ShellCodeBuilder& builder) -> std::unique_ptr<Shellcode>
    //{
    //   auto shellcode = std::make_unique<Shellcode>();
    //   std::size_t codeSize = builder.code_size();
    //   if (codeSize == 0)
    //     return nullptr;

    //  shellcode->buffer_ = nt::api::virtual_alloc_ex(hProcess, nullptr, codeSize, MEM_RESERVE | MEM_COMMIT,
    //                                                 PAGE_EXECUTE_READWRITE);

    //  if (shellcode->buffer_ == nullptr)
    //    return nullptr;
    //  builder.code_.relocate_to_base(reinterpret_cast<std::uint64_t>(shellcode->buffer_));
    //  std::vector<std::uint8_t> temp_buffer(codeSize);
    //  builder.code_.copy_flattened_data(temp_buffer.data(), codeSize);
    //  nt::api::write_process_memory(hProcess, shellcode->buffer_, temp_buffer.data(), codeSize, nullptr);
    //  shellcode->process_ = hProcess;
    //  shellcode->size_ = codeSize;
    //  shellcode->symbols_ =
    //      builder.global_symbols_ |
    //      std::ranges::views::transform(
    //          [&](const auto& pair)
    //          {
    //            return std::make_pair(pair.first, static_cast<std::uint8_t*>(shellcode->buffer_) +
    //                                                  builder.offset_of(pair.first));
    //          }) |
    //      std::ranges::to<std::map<std::string, void*>>();

    //  shellcode->entry_point_ = shellcode->symbol_address(builder.entry_point_name_);
    //  return shellcode;
    //}

   private:
    void* process_ = nullptr;
    void* buffer_ = nullptr;
    std::size_t size_ = 0;
    std::map<SymbolType, void*> symbols_;
    void* entry_point_ = nullptr;
  };
}  // namespace insomnia::injector