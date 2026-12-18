#pragma once

#include "core/dll_file.hpp"
#include "core/types.hpp"
#include "execution/executor.hpp"
#include "injection/method.hpp"
#include "injector/injection/injection_type.hpp"
#include "utility/utility.hpp"


namespace insomnia::injector
{

  template <InjectionType InjT, ExecutionType ExeT>
  class Injector
  {
   public:
    static auto inject(int pid, const DllFile& dll) -> bool
    {
      // 1. Open Process dengan RAII
      auto access =
          Executor<ExeT>::kProcessAccess | PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE;
      UniqueHandle hProcess(OpenProcess(access, FALSE, pid));
      if (!hProcess)
        return false;

      // 2. Build Shellcode
      auto injection_shellcode = InjectionMethod<InjT>::build(hProcess.get(), dll);
      if (not injection_shellcode)
        return false;
      // 3. Execution Phase
      return Executor<ExeT>::execute(hProcess.get(), injection_shellcode->entry_point(), nullptr);
    }
  };
}  // namespace insomnia::injector