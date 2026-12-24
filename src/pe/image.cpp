#include <vein/pe/image.hpp>

#include <cstring>
#include <fstream>
#include <system_error>

namespace vein
{

namespace
{

// IMAGE_FILE_DLL: peview does not expose the file-characteristic constants.
constexpr std::uint16_t k_image_file_dll = 0x2000;

auto to_vein_arch(Pe::Arch arch) -> Arch
{
  switch (arch)
  {
    case Pe::Arch::X32:
      return Arch::X86;
    case Pe::Arch::X64:
      return Arch::X64;
    default:
      return Arch::Unknown;
  }
}

}  // namespace

auto Image::load_file(const std::filesystem::path& path) -> Result<Image>
{
  std::error_code ec;
  if (!std::filesystem::exists(path, ec))
  {
    return Result<Image>::err(ErrorCode::FileNotFound, "file not found: " + path.string());
  }

  std::ifstream file(path, std::ios::binary | std::ios::ate);
  if (!file)
  {
    return Result<Image>::err(ErrorCode::InvalidArgument, "cannot open file: " + path.string());
  }

  const auto size = file.tellg();
  if (size < 0)
  {
    return Result<Image>::err(ErrorCode::InvalidImage, "cannot stat file size");
  }

  Image image;
  image.source_path_ = path;
  image.owned_.resize(static_cast<std::size_t>(size));
  file.seekg(0, std::ios::beg);
  if (size > 0 && !file.read(reinterpret_cast<char*>(image.owned_.data()), size))
  {
    return Result<Image>::err(ErrorCode::InvalidImage, "short read on file");
  }
  image.data_ = image.owned_;

  auto init_result = image.init();
  return init_result ? Result<Image>::ok(std::move(image))
                     : Result<Image>::err(init_result.error());
}

auto Image::from_memory(std::span<const std::uint8_t> data) -> Result<Image>
{
  Image image;
  image.owned_.assign(data.begin(), data.end());
  image.data_ = image.owned_;

  auto init_result = image.init();
  return init_result ? Result<Image>::ok(std::move(image))
                     : Result<Image>::err(init_result.error());
}

auto Image::init() -> Result<void>
{
  arch_ = to_vein_arch(Pe::PeArch::classify(data_));
  if (arch_ == Arch::Unknown)
  {
    return Result<void>::err(ErrorCode::InvalidImage, "unsupported or invalid PE arch");
  }

  switch (arch_)
  {
    case Arch::X86:
    {
      Pe::PeView<Pe::Arch::X32, Pe::ImgType::File> view{data_};
      if (!view.valid())
        return Result<void>::err(ErrorCode::InvalidImage, "invalid PE32 image");
      const auto* opt = view.headers().opt();
      const auto* nt = view.headers().nt();
      image_base_ = opt->ImageBase;
      size_of_image_ = opt->SizeOfImage;
      size_of_headers_ = opt->SizeOfHeaders;
      entry_point_rva_ = opt->AddressOfEntryPoint;
      file_alignment_ = opt->FileAlignment;
      section_alignment_ = opt->SectionAlignment;
      is_dll_ = (nt->FileHeader.Characteristics & k_image_file_dll) != 0;
      for (std::uint32_t i = 0; i < Pe::K_IMAGE_NUMBEROF_DIRECTORY_ENTRIES; ++i)
        directories_[i] = DirectoryInfo{opt->DataDirectory[i].VirtualAddress, opt->DataDirectory[i].Size};
      for (const auto& sec : view.sections())
      {
        SectionInfo info{};
        std::memcpy(info.name, sec.Name, 8);
        info.virtual_size = sec.Misc.VirtualSize;
        info.virtual_address = sec.VirtualAddress;
        info.raw_size = sec.SizeOfRawData;
        info.raw_ptr = sec.PointerToRawData;
        info.characteristics = sec.Characteristics;
        sections_.push_back(info);
      }
      return Result<void>::ok();
    }
    case Arch::X64:
    {
      Pe::PeView<Pe::Arch::X64, Pe::ImgType::File> view{data_};
      if (!view.valid())
        return Result<void>::err(ErrorCode::InvalidImage, "invalid PE32+ image");
      const auto* opt = view.headers().opt();
      const auto* nt = view.headers().nt();
      image_base_ = opt->ImageBase;
      size_of_image_ = opt->SizeOfImage;
      size_of_headers_ = opt->SizeOfHeaders;
      entry_point_rva_ = opt->AddressOfEntryPoint;
      file_alignment_ = opt->FileAlignment;
      section_alignment_ = opt->SectionAlignment;
      is_dll_ = (nt->FileHeader.Characteristics & k_image_file_dll) != 0;
      for (std::uint32_t i = 0; i < Pe::K_IMAGE_NUMBEROF_DIRECTORY_ENTRIES; ++i)
        directories_[i] = DirectoryInfo{opt->DataDirectory[i].VirtualAddress, opt->DataDirectory[i].Size};
      for (const auto& sec : view.sections())
      {
        SectionInfo info{};
        std::memcpy(info.name, sec.Name, 8);
        info.virtual_size = sec.Misc.VirtualSize;
        info.virtual_address = sec.VirtualAddress;
        info.raw_size = sec.SizeOfRawData;
        info.raw_ptr = sec.PointerToRawData;
        info.characteristics = sec.Characteristics;
        sections_.push_back(info);
      }
      return Result<void>::ok();
    }
    default:
      return Result<void>::err(ErrorCode::InvalidImage, "unsupported arch");
  }
}

auto Image::directory(std::uint32_t id) const noexcept -> DirectoryInfo
{
  if (id >= std::size(directories_))
    return {};
  return directories_[id].value_or(DirectoryInfo{});
}

}  // namespace vein
