#pragma once

#include <InsomniaCore/external/phnt/phnt.h>
#include <asmjit/asmjit.h>

#include <InsomniaCore/external/lazy_importer/lazy_importer.hpp>
#include <InsomniaCore/pe/pe.hpp>
#include <algorithm>
#include <cstdint>
#include <format>
#include <map>
#include <stdexcept>
#include <type_traits>
#include <utility>

#include "asmjit/core/operand.h"
#include "asmjit/x86/x86compiler.h"
#include "module_concept.hpp"


namespace insomnia::injector
{

  class AsmjitErrorHandler : public asmjit::ErrorHandler
  {
   public:
    void handle_error(asmjit::Error err, const char* message, asmjit::BaseEmitter* origin) override
    {
      // Gunakan format string untuk pesan error yang jelas
      std::string errorMsg = "Asmjit Error: " + std::string(asmjit::DebugUtils::error_as_string(err));
      if (message != nullptr)
        errorMsg += " (" + std::string(message) + ")";

      // Lempar exception agar builder berhenti dan kita bisa tahu modul mana yang gagal
      throw std::runtime_error(errorMsg);
    }
  };

  // class ShellCodeBuilder
  // {
  //  public:
  //   ShellCodeBuilder()
  //   {
  //     code_.init(asmjit::Environment::host(), 0);
  //     code_.attach(&compiler_);
  //     code_.set_error_handler(&error_handler_);
  //     code_.new_section(Out(rdata_section_), ".rdata", SIZE_MAX, SectionFlags::kNone, 0x10);
  //     code_.new_section(Out(data_section_), ".data", SIZE_MAX, SectionFlags::kNone, 0x1000);
  //     text_section_ = code_.text_section();  // NOLINT
  //     compiler_.add_diagnostic_options(DiagnosticOptions::kRAAnnotate);
  //   }
  //   ~ShellCodeBuilder() = default;

  //   template <typename T>
  //   auto embed_data(std::string_view name, const T& data) -> asmjit::Label
  //   {
  //     return embed_data(name, &data, sizeof(T));
  //   }

  //   auto embed_data(std::string_view name, const void* data, std::size_t size) -> asmjit::Label
  //   {
  //     return alloc_data(compiler_, name, data, size);
  //   }
  //   auto alloc_data(x86::Compiler& cc, std::string_view name, const void* data, std::size_t size)
  //       -> asmjit::Label
  //   {
  //     if (size == 0)
  //       return {};

  //     asmjit::Label label = name.empty() ? cc.new_label() : cc.new_named_label(name.data(), name.size());

  //     // 1. Simpan kursor saat ini (posisi di dalam .text / fungsi)
  //     asmjit::BaseNode* prev_cursor = cc.cursor();

  //     // 2. Set kursor ke nullptr untuk sementara keluar dari aliran fungsi saat ini
  //     cc.set_cursor(nullptr);

  //     // 3. Pindah ke data section
  //     cc.section(data_section_);
  //     cc.bind(label);

  //     if (data != nullptr)
  //       cc.embed(data, static_cast<uint32_t>(size));
  //     else
  //       cc.embed_uint8(0, static_cast<uint32_t>(size));

  //     cc.align(asmjit::AlignMode::kData, 8);

  //     // 4. Kembali ke text section
  //     cc.section(text_section_);

  //     // 5. Kembalikan kursor ke posisi semula agar instruksi berikutnya
  //     //    tetap masuk ke dalam fungsi yang sedang dibuat
  //     cc.set_cursor(prev_cursor);

  //     if (!name.empty())
  //       global_symbols_.emplace(std::string(name), label);

  //     return label;
  //   }

  //   [[nodiscard]] auto create_shared_label(const std::string& name) -> asmjit::Label
  //   {
  //     auto it = std::ranges::find_if(global_symbols_.begin(), global_symbols_.end(),
  //                                    [&name](const auto& label) { return label.first == name; });
  //     if (it != global_symbols_.end())
  //       throw std::runtime_error("Label already exists: " + name);

  //     asmjit::Label label = compiler_.new_label();
  //     global_symbols_.emplace(name, label);
  //     return label;
  //   }

  //   [[nodiscard]] auto get_shared_label(const std::string& name) const -> asmjit::Label
  //   {
  //     auto it = global_symbols_.find(name);
  //     if (it == global_symbols_.end())
  //       throw std::runtime_error("Label not found: " + name);
  //     return it->second;
  //   }

  //   [[nodiscard]] auto contains_shared_label(const std::string& name) const -> bool
  //   {
  //     auto it = global_symbols_.find(name);
  //     return it != global_symbols_.end();
  //   }

  //   auto finalize()
  //   {
  //     compiler_.finalize();

  //     code_.flatten();
  //     if (code_.has_unresolved_fixups())
  //       code_.resolve_cross_section_fixups();
  //   }

  //   [[nodiscard]] auto code_size() const
  //   {
  //     return code_.code_size();
  //   }

  //   [[nodiscard]] auto offset_of(const std::string& name) const -> std::uint64_t
  //   {
  //     auto lbl = get_shared_label(name);
  //     if (!lbl.is_valid())
  //       throw std::runtime_error("Label not found: " + std::string(name));

  //     // Pastikan ini dipanggil SETELAH finalize()
  //     return code_.label_offset_from_base(lbl);
  //   }

  //  public:
  //   template <typename T>
  //   auto get_module_label()
  //   {
  //     return get_shared_label(std::string(T::name()));
  //   }

  //   template <typename... ShellModule, class... ContextTs>
  //   void emit_module(ContextTs&&... contexts)
  //   {
  //     (emit_module_dispatch<ShellModule>(std::forward(contexts)), ...);
  //   }

  //   template <typename... ShellModule>
  //   void emit_module()
  //   {
  //     (emit_module_dispatch<ShellModule>(), ...);
  //   }

  //  private:
  //   template <typename Module, typename... Args>
  //   auto emit_module_dispatch(Args&&... args)
  //   {
  //     // validate_requirements_runtime<Module>();
  //     if (std::ranges::find_if(global_symbols_, [](auto& pair) { return pair.first == Module::name(); }) !=
  //         global_symbols_.end())
  //       return;

  //     if constexpr (requires { typename Module::requirements; })
  //     {
  //       emit_requirements(typename Module::requirements{}, std::forward<Args>(args)...);
  //     }

  //     if constexpr (requires { Module::emit(this, compiler_, std::forward<Args>(args)...); })
  //     {
  //       global_symbols_[std::string(Module::name())] =
  //           Module::emit(this, compiler_, std::forward<Args>(args)...);
  //       compiler_.align(asmjit::AlignMode::kData, 8);
  //     }
  //     else if constexpr (requires { Module::emit(this, compiler_); })
  //     {
  //       global_symbols_[std::string(Module::name())] = Module::emit(this, compiler_);
  //       compiler_.align(asmjit::AlignMode::kData, 8);
  //     }
  //     else
  //     {
  //       static_assert(sizeof(Module) == 0, "Module does not have valid emit()");
  //     }
  //   }

  //   template <typename Module, typename Tuple>
  //   auto emit_from_tuple(Tuple&& tup)
  //   {
  //     return std::apply([&](auto&&... args)
  //                       { return emit_module_dispatch<Module>(std::forward<decltype(args)>(args)...); },
  //                       std::forward<Tuple>(tup));
  //   }

  //   template <typename... Deps, typename... Args>
  //   void emit_requirements(detail::depends_on<Deps...>, Args&&... args)
  //   {
  //     emit_module<Deps...>(std::forward<Args>(args)...);
  //   }

  //  private:
  //   friend class Shellcode;
  //   friend class ShellcodeCompiler;
  //   asmjit::CodeHolder code_;
  //   asmjit::x86::Compiler compiler_;
  //   asmjit::Section* text_section_ = nullptr;
  //   asmjit::Section* rdata_section_ = nullptr;
  //   asmjit::Section* data_section_ = nullptr;
  //   AsmjitErrorHandler error_handler_;
  //   std::map<std::string, asmjit::Label> global_symbols_;
  //   std::string_view entry_point_name_;
  // };

  struct ShellcodeContext
  {
    ShellcodeContext()
    {
      code_.init(asmjit::Environment::host(), 0);
      code_.set_error_handler(&error_handler_);
      code_.new_section(Out(data_section_), ".data", SIZE_MAX, SectionFlags::kNone, 0x1000);
      text_section_ = code_.text_section();  // NOLINT
    }
    asmjit::CodeHolder code_;
    asmjit::Section* text_section_ = nullptr;
    asmjit::Section* data_section_ = nullptr;
    AsmjitErrorHandler error_handler_;
    std::map<SymbolType, asmjit::Label> global_symbols_;
  };

  template <typename T>
  concept Numeric = std::is_arithmetic_v<T> || std::is_enum_v<T> || std::is_pointer_v<T> || std::is_null_pointer_v<T>;

  class ShellcodeCompiler : public asmjit::x86::Compiler
  {
   public:
    using Base = asmjit::x86::Compiler::Base;
    ShellcodeCompiler() = delete;
    explicit ShellcodeCompiler(ShellcodeContext* ctx) : asmjit::x86::Compiler(&ctx->code_), ctx_(ctx) {}

    template <typename Module, typename Context>
    auto emit_module(Context&& ctx) -> asmjit::Label
    {
      auto& label = ctx_->global_symbols_[Module::id()];
      if (label.is_valid())
        return label;

      if constexpr (requires { typename Module::requirements; })
      {
        _emit_requirements(typename Module::requirements{}, std::forward<Context>(ctx));
      }

      if constexpr (requires { Module::emit(*this, std::forward<Context>(ctx)); })
      {
        label = Module::emit(*this, std::forward<Context>(ctx));
      }
      else if constexpr (requires { Module::emit(*this); })
      {
        label = Module::emit(*this);
      }
      else
      {
        static_assert(sizeof(Module) == 0, "Module does not have valid emit()");
      }

      this->align(AlignMode::kData, 16);
      return label;
    }

    auto embed_data(const void* data, std::size_t dataSize) -> asmjit::Label
    {
      return _embed_data(data, dataSize);
    }
    template <SymbolID name>
    auto embed_data(void* data, std::size_t dataSize) -> asmjit::Label
    {
      auto result = _embed_data(data, dataSize);
      ctx_->global_symbols_[name.id()] = result;
      return result;
    }

    template <SymbolID name_id>
    [[nodiscard]] auto create_shared_label() -> asmjit::Label
    {
      auto& label = ctx_->global_symbols_[name_id.id()];
      if (!label.is_valid())
        label = this->new_label();
      return label;
    }

    template <SymbolID name_id>
    [[nodiscard]] auto offset_of() -> std::uint64_t
    {
      return ctx_->code_.label_offset_from_base(get_shared_label<name_id>());
    }

    [[nodiscard]] auto get_shared_label(SymbolType id) -> asmjit::Label
    {
      auto it = ctx_->global_symbols_.find(id);
      if (it == ctx_->global_symbols_.end())
        throw std::runtime_error(std::format("Label not found: {}", id));
      return it->second;
    }

    template <SymbolID id>
    [[nodiscard]] auto get_shared_label() -> asmjit::Label
    {
      return get_shared_label(id);
    }

    template <typename T>
    auto get_module_label()
    {
      return get_shared_label(T::id());
    }

    auto get_shellcode_context() -> ShellcodeContext*
    {
      return ctx_;
    }

   private:
    template <typename... Deps, typename Context>
    void _emit_requirements([[maybe_unused]] detail::depends_on<Deps...> dep, Context&& ctx)
    {
      ((emit_module<Deps>(std::forward<Context>(ctx))), ...);
    }

    auto _embed_data(const void* data, std::size_t size) -> asmjit::Label
    {
      auto* prev_cursor = this->set_cursor(nullptr);
      this->section(ctx_->data_section_);

      auto label = this->new_label();
      this->bind(label);
      
      if (data == nullptr)
        asmjit::x86::Compiler::embed_int8(0,  size);
      else
        asmjit::x86::Compiler::embed(data, size);

      this->align(AlignMode::kZero, 8);

      this->section(ctx_->text_section_);
      this->set_cursor(prev_cursor);

      return label;
    }

   private:
    ShellcodeContext* ctx_;
  };
}  // namespace insomnia::injector