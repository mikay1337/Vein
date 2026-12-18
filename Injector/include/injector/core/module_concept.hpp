#pragma once

#include <asmjit/asmjit.h>
#include <asmjit/core/type.h>

#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

#define MODULE_CALL_IMPL(MODULE_TYPE)                                                                     \
 private:                                                                                                 \
  template <typename... ProvidedArgs, std::size_t... I>                                                   \
  static auto invoke_set_args_impl(std::index_sequence<I...>, InvokeNode* invoke, ProvidedArgs&&... args) \
  {                                                                                                       \
    ((invoke->set_arg(I, std::forward<ProvidedArgs>(args))), ...);                                        \
  }                                                                                                       \
                                                                                                          \
 public:                                                                                                  \
  template <typename... ProvidedArgs>                                                                     \
  static auto call(ShellcodeCompiler& cc, ProvidedArgs&&... args)                                         \
  {                                                                                                       \
    static_assert(sizeof...(ProvidedArgs) == std::tuple_size_v<typename Sig::ArgsTuple>,                  \
                  "Error: Incorrect number of arguments for " #MODULE_TYPE "::call");                     \
    InvokeNode* invoke = nullptr;                                                                         \
    cc.invoke(Out(invoke), cc.get_module_label<MODULE_TYPE>(), Sig::get());                               \
    invoke_set_args_impl(std::make_index_sequence<sizeof...(ProvidedArgs)>{}, invoke,                     \
                         std::forward<ProvidedArgs>(args)...);                                            \
    auto ret = cc.new_gpz();                                                                              \
    invoke->set_ret(0, ret);                                                                              \
    return ret;                                                                                           \
  }

namespace insomnia::injector
{

  using namespace asmjit;

  template <typename Ret, typename... Args>
  struct ModuleSignature
  {
    using ReturnType = Ret;
    using ArgsTuple = std::tuple<Args...>;
    using FuncPtr = ReturnType (*)(Args...);

    static auto get()
    {
      return asmjit::FuncSignature::build<Ret, Args...>();
    }
  };

  namespace detail
  {
    template <typename... Ts>
    struct depends_on
    {
    };

    struct InvokeSignature
    {
      template <typename T, std::size_t I>
      static auto fix_args_type_impl(asmjit::FuncSignature& sig)
      {
        if constexpr (std::is_same_v<T, asmjit::Imm> || std::is_same_v<T, std::nullptr_t>)
        {
          sig._args[I] = asmjit::TypeId::kIntPtr;
        }
        else
        {
          sig._args[I] = TypeId(TypeUtils::TypeIdOfT<T>::kTypeId);
        }
      }
      template <typename... Args, std::size_t... I>
      static auto fix_args_type(std::index_sequence<I...>, asmjit::FuncSignature& sig)
      {
        (fix_args_type_impl<Args, I>(sig), ...);
      }
      template <typename Ret, typename... Args>
      static auto build()
      {
        asmjit::FuncSignature result = asmjit::FuncSignature::build<Ret>();
        if constexpr (sizeof...(Args) > 0)
        {
          result._arg_count = sizeof...(Args);
          fix_args_type<Args...>(std::make_index_sequence<sizeof...(Args)>{}, result);
        }
        return result;
      }
    };

    template <typename... ProvidedArgs, std::size_t... I>
    static auto invoke_set_args_impl(std::index_sequence<I...>, InvokeNode* invoke, ProvidedArgs&&... args)
    {
      ((invoke->set_arg(I, std::forward<ProvidedArgs>(args))), ...);
    }
    template <typename Ret, typename Fn, typename... Args>
    static auto invoke(asmjit::x86::Compiler& cc, Fn target, Args&&... args)
    {
      InvokeNode* invoke = nullptr;
      auto ret = cc.new_gpz();
      if constexpr (std::is_pointer_v<Fn> || std::is_integral_v<Fn> || std::is_function_v<Fn>)
      {
        auto target_addr = cc.new_gpz();
        cc.mov(target_addr, Imm(target));
        cc.invoke(Out(invoke), target_addr, InvokeSignature::build<Ret, Args...>());
      }
      else
      {
        cc.invoke(Out(invoke), target, InvokeSignature::build<Ret, Args...>());
      }
      invoke_set_args_impl(std::make_index_sequence<sizeof...(Args)>{}, invoke, std::forward<Args>(args)...);
      invoke->set_ret(0, ret);
      return ret;
    }

  }  // namespace detail

  using SymbolType = std::uint64_t;

  template <std::size_t N>
  struct SymbolID
  {
    SymbolType value;
    consteval SymbolID(const char (&s)[N]) noexcept : value(0xCBF29CE484222325)
    {
      for (std::size_t i = 0; i < N; ++i)
      {
        value ^= s[i];
        value *= 0x00000100000001B3;
      }
    }

    operator SymbolType() const noexcept { return value; }

    [[nodiscard]] constexpr auto id() const noexcept -> SymbolType
    {
      return value;
    }
  };

}  // namespace insomnia::injector