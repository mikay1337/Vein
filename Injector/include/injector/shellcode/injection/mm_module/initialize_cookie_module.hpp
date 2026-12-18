#pragma once

#include "InsomniaCore/pe/pe.hpp"
#include "injector/core/shellcode_compiler.hpp"
#include "injector/injection/injection_type.hpp"


namespace insomnia::injector::shellcode
{
  using namespace asmjit;
  class IntiliazeCookieModule
  {
   public:
    using Sig = ModuleSignature<int, void*>;
    static auto name() noexcept -> std::string_view
    {
      return "ManualMap::IntiliazeCookie";
    }
    static constexpr auto id() noexcept -> SymbolType
    {
      return SymbolID("ManualMap::IntiliazeCookie").id();
    }
    MODULE_CALL_IMPL(IntiliazeCookieModule);
    static auto emit(ShellcodeCompiler& cc, InjectionContext& ctx) -> Label
    {
      auto* fn = cc.add_func(FuncSignature::build<int, void*>());
      Pe::Pe64File pe(ctx.dll_file_.get_memory_data());
      auto pImageBaseLabel = cc.get_shared_label<"pImageBase">();
      auto pImageBase = cc.new_gpz("pImageBase");
      cc.mov(pImageBase, x86::ptr(pImageBaseLabel));

      // 2. Kalkulasi Cookie Baru
      auto new_cookies = cc.new_gpz("new_cookies");
      auto temp_value = cc.new_gpz();
      cc.mov(new_cookies, pImageBase);
      cc.mov(temp_value, 0x0000FFFFFFFFFFFF);
      cc.and_(new_cookies, temp_value);

      Label finish_cookies = cc.new_label();
      Label try_complex_cookie = cc.new_label();

      // if (new_cookie == 0x2B992DDFA232)
      cc.mov(temp_value, 0x2B992DDFA232);
      cc.cmp(new_cookies, temp_value);
      cc.jne(try_complex_cookie);
      cc.inc(new_cookies);
      cc.jmp(finish_cookies);

      cc.bind(try_complex_cookie);
      // else if (!(new_cookie & 0x0000FFFF00000000))
      auto mask = cc.new_gpz();
      cc.mov(mask, 0x0000FFFF00000000);
      cc.test(new_cookies, mask);
      cc.jne(finish_cookies);  // Jika tidak nol, lewati (karena logic-nya "if NOT")

      auto temp = cc.new_gpz();
      cc.mov(temp, new_cookies);
      cc.or_(temp, 0x4711);
      cc.shl(temp, 16);
      cc.or_(new_cookies, temp);

      cc.bind(finish_cookies);

      // 3. Update Load Config
      const auto* dir = pe.directory(Pe::K_IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG);

      if (dir != nullptr && dir->Size > 0)
      {
        auto pLoadConfig = cc.new_gpz("pLoadConfig");
        cc.lea(pLoadConfig, ptr(pImageBase, static_cast<int>(dir->VirtualAddress)));

        // SecurityCookie di LoadConfig x64 berisi VA (Virtual Address)
        // Kita harus mengambil alamat tersebut, lalu menulis nilainya ke sana.
        auto pCookieAddr = cc.new_gpz("pCookieAddr");
        cc.lea(pCookieAddr, ptr(pLoadConfig, offsetof(Pe::ImageLoadConfigDirectory64, SecurityCookie)));

        // Sekarang pCookieAddr berisi alamat asli di memori tempat cookie berada
        cc.mov(qword_ptr(pCookieAddr), new_cookies);
      }

      cc.xor_(x86::eax, x86::eax);
      cc.ret();

      cc.end_func();
      return fn->label();
    }
  };
}  // namespace insomnia::injector::shellcode