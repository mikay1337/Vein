#include "vein/remote/deployment.hpp"

#include <Windows.h>

#include "vein/nt/ntdll.hpp"

namespace vein::remote
{

auto Deployment::free_region(HANDLE process_handle, const StubRegion& region) -> void
{
  if (process_handle == nullptr || region.base == 0)
    return;
  const auto& ntdll = nt::get_ntdll();
  if (!ntdll.valid() || ntdll.free_virtual_memory == nullptr)
    return;
  void* base = reinterpret_cast<void*>(region.base);
  SIZE_T size = 0;
  (void)ntdll.free_virtual_memory(process_handle, &base, &size, MEM_RELEASE);
}

auto deploy_stub(const RemoteMemory& mem, const std::vector<std::uint8_t>& code,
                 const std::vector<std::uint8_t>& data, bool low) -> Result<StubRegion>
{
  StubRegion region{};
  region.code_bytes = code.size();
  region.data_bytes = data.size();
  const std::size_t data_page = region.data_offset(region);
  const std::size_t total = data_page + align_up(data.size() == 0 ? kPageSize : data.size(), kPageSize);
  region.size = total;

  auto base_result = low ? mem.allocate_low(total, PAGE_READWRITE) : mem.allocate(0, total, PAGE_READWRITE);
  if (!base_result)
    return Result<StubRegion>::err(base_result.error());
  region.base = base_result.value();

  auto fail = [&](Error error) -> Result<StubRegion> {
    (void)mem.free(region.base);
    return Result<StubRegion>::err(error);
  };

  if (!code.empty())
  {
    if (auto w = mem.write(region.base, code.data(), code.size()); !w)
      return fail(w.error());
  }
  if (!data.empty())
  {
    if (auto w = mem.write(region.base + data_page, data.data(), data.size()); !w)
      return fail(w.error());
  }
  if (!code.empty())
  {
    if (auto pr = mem.protect(region.base, code.size(), PAGE_EXECUTE_READ); !pr)
      return fail(pr.error());
  }
  return Result<StubRegion>::ok(region);
}

}  // namespace vein::remote
