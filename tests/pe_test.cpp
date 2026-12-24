#include <cassert>
#include <cstdint>
#include <cstring>
#include <print>
#include <vector>

#include "peview/pe.hpp"
#include "vein/pe/image.hpp"

namespace
{

// File-header characteristic and machine constants: peview does not expose them.
constexpr std::uint16_t k_image_file_machine_i386 = 0x014C;
constexpr std::uint16_t k_image_file_machine_amd64 = 0x8664;
constexpr std::uint16_t k_image_file_executable_image = 0x0002;
constexpr std::uint16_t k_image_file_dll = 0x2000;

// Build a minimal PE32 file image with one section ".text".
std::vector<std::uint8_t> make_pe32()
{
  std::vector<std::uint8_t> data(0x1000, 0);

  auto* dos = reinterpret_cast<Pe::ImageDosHeader*>(data.data());
  dos->e_magic = Pe::PeMagic::k_mz;
  dos->e_lfanew = 0x80;

  auto* nt = reinterpret_cast<Pe::ImageNtHeaders32*>(data.data() + 0x80);
  nt->Signature = Pe::PeMagic::k_pe;
  nt->FileHeader.Machine = k_image_file_machine_i386;
  nt->FileHeader.NumberOfSections = 1;
  nt->FileHeader.SizeOfOptionalHeader = sizeof(Pe::ImageOptionalHeader32);
  nt->FileHeader.Characteristics = k_image_file_dll | k_image_file_executable_image;
  nt->OptionalHeader.Magic = Pe::Types<Pe::Arch::X32>::k_magic;
  nt->OptionalHeader.ImageBase = 0x10000000;
  nt->OptionalHeader.SectionAlignment = 0x1000;
  nt->OptionalHeader.FileAlignment = 0x200;
  nt->OptionalHeader.SizeOfImage = 0x2000;
  nt->OptionalHeader.SizeOfHeaders = 0x200;
  nt->OptionalHeader.AddressOfEntryPoint = 0x1000;

  auto* sec = reinterpret_cast<Pe::ImageSectionHeader*>(reinterpret_cast<std::uint8_t*>(&nt->OptionalHeader) +
                                                        sizeof(Pe::ImageOptionalHeader32));
  std::memcpy(sec->Name, ".text\0\0\0", 8);
  sec->Misc.VirtualSize = 0x100;
  sec->VirtualAddress = 0x1000;
  sec->SizeOfRawData = 0x200;
  sec->PointerToRawData = 0x200;

  return data;
}

// Build a minimal PE32+ file image with one section ".text".
std::vector<std::uint8_t> make_pe64()
{
  std::vector<std::uint8_t> data(0x1000, 0);

  auto* dos = reinterpret_cast<Pe::ImageDosHeader*>(data.data());
  dos->e_magic = Pe::PeMagic::k_mz;
  dos->e_lfanew = 0x80;

  auto* nt = reinterpret_cast<Pe::ImageNtHeaders64*>(data.data() + 0x80);
  nt->Signature = Pe::PeMagic::k_pe;
  nt->FileHeader.Machine = k_image_file_machine_amd64;
  nt->FileHeader.NumberOfSections = 1;
  nt->FileHeader.SizeOfOptionalHeader = sizeof(Pe::ImageOptionalHeader64);
  nt->FileHeader.Characteristics = k_image_file_dll | k_image_file_executable_image;
  nt->OptionalHeader.Magic = Pe::Types<Pe::Arch::X64>::k_magic;
  nt->OptionalHeader.ImageBase = 0x180000000ULL;
  nt->OptionalHeader.SectionAlignment = 0x1000;
  nt->OptionalHeader.FileAlignment = 0x200;
  nt->OptionalHeader.SizeOfImage = 0x2000;
  nt->OptionalHeader.SizeOfHeaders = 0x200;
  nt->OptionalHeader.AddressOfEntryPoint = 0x1000;

  auto* sec = reinterpret_cast<Pe::ImageSectionHeader*>(reinterpret_cast<std::uint8_t*>(&nt->OptionalHeader) +
                                                        sizeof(Pe::ImageOptionalHeader64));
  std::memcpy(sec->Name, ".text\0\0\0", 8);
  sec->Misc.VirtualSize = 0x100;
  sec->VirtualAddress = 0x1000;
  sec->SizeOfRawData = 0x200;
  sec->PointerToRawData = 0x200;

  return data;
}

bool test_pe32()
{
  const auto data = make_pe32();
  if (Pe::PeArch::classify(data) != Pe::Arch::X32)
    return false;

  Pe::PeView<Pe::Arch::X32, Pe::ImgType::File> view{data};
  if (!view.valid())
    return false;
  if (view.sections().size() != 1)
    return false;
  if (std::memcmp(view.sections()[0].Name, ".text", 5) != 0)
    return false;

  auto image = vein::Image::from_memory(data);
  if (!image)
    return false;
  if (image.value().arch() != vein::Arch::X86)
    return false;
  if (image.value().image_base() != 0x10000000)
    return false;
  if (image.value().size_of_image() != 0x2000)
    return false;
  if (!image.value().is_dll())
    return false;
  return true;
}

bool test_pe64()
{
  const auto data = make_pe64();
  if (Pe::PeArch::classify(data) != Pe::Arch::X64)
    return false;

  Pe::PeView<Pe::Arch::X64, Pe::ImgType::File> view{data};
  if (!view.valid())
    return false;
  if (view.sections().size() != 1)
    return false;

  auto image = vein::Image::from_memory(data);
  if (!image)
    return false;
  if (image.value().arch() != vein::Arch::X64)
    return false;
  if (image.value().image_base() != 0x180000000ULL)
    return false;
  return true;
}

bool test_truncated_rejected()
{
  std::vector<std::uint8_t> data{'M', 'Z'};
  // Must fail validation rather than crash.
  auto image = vein::Image::from_memory(data);
  return !image.success();
}

bool test_by_offset_bounds()
{
  const auto data = make_pe32();
  Pe::PeView<Pe::Arch::X32, Pe::ImgType::File> view{data};
  const auto* p = view.byOffset<Pe::ImageSectionHeader>(0x100000);
  return p == nullptr;
}

}  // namespace

int main()
{
  bool ok = true;
  ok &= test_pe32();
  ok &= test_pe64();
  ok &= test_truncated_rejected();
  ok &= test_by_offset_bounds();
  if (!ok)
  {
    std::println(stderr, "pe_test FAILED");
    return 1;
  }
  std::println("pe_test OK");
  return 0;
}
