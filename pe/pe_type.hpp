#pragma once

//
// pe_type.hpp
//
// Architecture-parameterized type bundles, directory tag types,
// DirectoryDescriptor, and alignment helpers.
//

#include <bit>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>

#include "pe_type_compat.hpp"

namespace Pe
{
  // -----------------------------------------------------------------------
  // Enumerations
  // -----------------------------------------------------------------------
  enum class Arch : uint8_t  // NOLINT
  {
    Unknown,
    X32,
    X64,
    Native = (sizeof(size_t) == sizeof(uint32_t) ? X32 : X64),
    Inverse = (Native == X32 ? X64 : X32)
  };
  enum class ImgType : uint8_t
  {
    File,
    Module
  };
  enum class ImportType : std::uint8_t
  {
    Unknown,
    Name,
    Ordinal
  };
  enum class ExportType : std::uint8_t
  {
    Unknown,
    Exact,
    Forwarder
  };
  enum class RelocType : std::uint8_t
  {
    Unknown,
    Absolute,
    High,
    Low,
    Highlow,
    Highadj,
    Dir64
  };

  // -----------------------------------------------------------------------
  // Reloc entry (2 bytes, matches the raw block entry layout)
  // -----------------------------------------------------------------------
  struct Reloc
  {
    unsigned short offsetInPage : 12;
    unsigned short rawType : 4;  // IMG_REL_BASED_***
    [[nodiscard]] auto type() const noexcept -> RelocType
    {
      switch (rawType)
      {
        case K_IMAGE_REL_BASED_ABSOLUTE:
          return RelocType::Absolute;
        case K_IMAGE_REL_BASED_HIGH:
          return RelocType::High;
        case K_IMAGE_REL_BASED_LOW:
          return RelocType::Low;
        case K_IMAGE_REL_BASED_HIGHLOW:
          return RelocType::Highlow;
        case K_IMAGE_REL_BASED_HIGHADJ:
          return RelocType::Highadj;
        case K_IMAGE_REL_BASED_DIR64:
          return RelocType::Dir64;
        default:
          return RelocType::Unknown;
      }
    }
  };
  static_assert(sizeof(Reloc) == sizeof(unsigned short), "Invalid size of Reloc");

  // -----------------------------------------------------------------------
  // GenericTypes — arch-independent PE struct aliases
  // -----------------------------------------------------------------------
  struct GenericTypes
  {
    using DosHeader = ImageDosHeader;
    using ImgDataDir = ImageDataDirectory;
    using SecHeader = ImageSectionHeader;
    using ImgImportByName = ImageImportByName;
    using BoundForwarderRef = ImageBoundForwarderRef;
    using FnImageTlsCallback = FnImageTlsCallback;
    // For x86 build compatibility on platforms that may not have RUNTIME_FUNCTION
    struct RuntimeFunction
    {
      uint32_t BeginAddress;
      uint32_t EndAddress;
      union
      {
        uint32_t UnwindInfoAddress;
        uint32_t UnwindData;
      } UnwindInfo;
    };
    union ExportAddressTableEntry
    {
      Rva address;
      Rva forwarderString;
    };
    struct RelocsTableHeader
    {
      Rva pageRva;
      uint32_t relocsSizeInBytes;
    };
    struct RelocsTable
    {
      RelocsTableHeader hdr;
      Reloc relocs[1];  // NOLINT
      [[nodiscard]] auto count() const noexcept -> std::uint32_t
      {
        return hdr.relocsSizeInBytes / sizeof(Reloc);
      }
    };
  };

  // -----------------------------------------------------------------------
  // PE Magic constants
  // -----------------------------------------------------------------------
  struct PeMagic
  {
    static constexpr std::uint16_t k_mz = 0x5A4D;
    static constexpr std::uint32_t k_pe = 0x00004550;
  };
  // -----------------------------------------------------------------------
  // Arch-specialised type bundles
  // -----------------------------------------------------------------------
  template <Arch arch>
  struct Types;

  template <>
  struct Types<Arch::X32> : public GenericTypes
  {
    using NtHeaders = ImageNtHeaders32;
    using OptHeader = ImageOptionalHeader32;
    using ImgThunk = ImageThunkData32;
    using TlsDir = ImageTlsDirectory32;
    using LoadConfigDir = ImageLoadConfigDirectory32;
    union ImportAddressTableEntry
    {
      uint32_t raw;
      ImgThunk thunk;
      struct
      {
        Rva hintNameRva : 31;
      } name;
      struct
      {
        uint32_t ord : 16;
      } ordinal;
      struct
      {
        uint32_t reserved : 31;
        uint32_t importByOrdinal : 1;
      } importType;
      [[nodiscard]] auto valid() const noexcept -> bool
      {
        return raw != 0;
      }
      [[nodiscard]] auto type() const noexcept -> ImportType
      {
        if (!valid())
        {
          return ImportType::Unknown;
        }
        return (importType.importByOrdinal ? ImportType::Ordinal : ImportType::Name);
      }
    };
    static_assert(sizeof(ImportAddressTableEntry) == sizeof(uint32_t));
    using ImportLookupTableEntry = ImportAddressTableEntry;
    using ImportNameTableEntry = ImportAddressTableEntry;
    using import_address_table = ImportAddressTableEntry;
    using import_lookup_table = ImportLookupTableEntry;
    using import_name_table_entry = ImportNameTableEntry;
    static constexpr uint16_t k_magic = 0x010BU;  // PE32
  };

  template <>
  struct Types<Arch::X64> : public GenericTypes
  {
    using NtHeaders = ImageNtHeaders64;
    using OptHeader = ImageOptionalHeader64;
    using ImgThunk = ImageThunkData64;
    using TlsDir = ImageTlsDirectory64;
    using LoadConfigDir = ImageLoadConfigDirectory64;
    union ImportAddressTableEntry
    {
      uint64_t raw;
      ImgThunk thunk;
      struct
      {
        Rva hintNameRva : 31;
      } name;
      struct
      {
        uint64_t ord : 16;
      } ordinal;
      struct
      {
        uint64_t reserved : 63;
        uint64_t importByOrdinal : 1;
      } importType;
      [[nodiscard]] auto valid() const noexcept -> bool
      {
        return raw != 0;
      }
      [[nodiscard]] auto type() const noexcept -> ImportType
      {
        if (!valid())
        {
          return ImportType::Unknown;
        }
        return (importType.importByOrdinal ? ImportType::Ordinal : ImportType::Name);
      }
    };
    static_assert(sizeof(ImportAddressTableEntry) == sizeof(uint64_t));
    using ImportLookupTableEntry = ImportAddressTableEntry;
    using ImportNameTableEntry = ImportAddressTableEntry;
    using import_address_table = ImportAddressTableEntry;
    using import_lookup_table = ImportLookupTableEntry;
    using import_name_table_entry = ImportNameTableEntry;
    static constexpr uint16_t k_magic = 0x020BU;  // PE32+
  };

  // -----------------------------------------------------------------------
  // Architecture classifier
  // -----------------------------------------------------------------------

  struct PeArch
  {
    static auto classify(const void* base) noexcept -> Arch
    {
      if (!base)
      {
        return Arch::Unknown;
      }
      const auto* const dos = reinterpret_cast<const ImageDosHeader*>(base);
      if (dos->e_magic != PeMagic::k_mz || dos->e_lfanew <= 0)
      {
        return Arch::Unknown;
      }
      const auto* const nt = reinterpret_cast<const ImageNtHeaders32*>(
          reinterpret_cast<const std::uint8_t*>(base) + dos->e_lfanew);
      if (nt->Signature != PeMagic::k_pe)
      {
        return Arch::Unknown;
      }
      if (nt->OptionalHeader.Magic == Types<Arch::X32>::k_magic)
      {
        return Arch::X32;
      }
      if (nt->OptionalHeader.Magic == Types<Arch::X64>::k_magic)
      {
        return Arch::X64;
      }
      return Arch::Unknown;
    }
    static auto classify(std::span<const std::uint8_t> data) noexcept -> Arch
    {
      if (data.size() < sizeof(ImageDosHeader))
      {
        return Arch::Unknown;
      }
      const auto* const dos = reinterpret_cast<const ImageDosHeader*>(data.data());
      if (dos->e_magic != PeMagic::k_mz || dos->e_lfanew <= 0)
      {
        return Arch::Unknown;
      }
      if (static_cast<std::size_t>(dos->e_lfanew) + sizeof(ImageNtHeaders32) > data.size())
      {
        return Arch::Unknown;
      }
      const auto* const nt = reinterpret_cast<const ImageNtHeaders32*>(data.data() + dos->e_lfanew);
      if (nt->Signature != PeMagic::k_pe)
      {
        return Arch::Unknown;
      }
      if (nt->OptionalHeader.Magic == Types<Arch::X32>::k_magic)
      {
        return Arch::X32;
      }
      if (nt->OptionalHeader.Magic == Types<Arch::X64>::k_magic)
      {
        return Arch::X64;
      }
      return Arch::Unknown;
    }
  };

  // -----------------------------------------------------------------------
  // Directory tag types
  // -----------------------------------------------------------------------
  template <typename DirStruct, uint32_t Id>
  struct Dir
  {
    using Type = DirStruct;
    static constexpr uint32_t k_id = Id;
  };
  using DirImports = Dir<ImageImportDescriptor, K_IMAGE_DIRECTORY_ENTRY_IMPORT>;
  using DirDelayedImports = Dir<ImageDelayloadDescriptor, K_IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT>;
  using DirBoundImports = Dir<ImageBoundImportDescriptor, K_IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT>;
  using DirExports = Dir<ImageExportDirectory, K_IMAGE_DIRECTORY_ENTRY_EXPORT>;
  using DirRelocs = Dir<ImageBaseRelocation, K_IMAGE_DIRECTORY_ENTRY_BASERELOC>;
  using DirExceptions = Dir<GenericTypes::RuntimeFunction, K_IMAGE_DIRECTORY_ENTRY_EXCEPTION>;
  using DirDebug = Dir<ImageDebugDirectory, K_IMAGE_DIRECTORY_ENTRY_DEBUG>;
  template <Arch arch>
  using DirTls = Dir<typename Types<arch>::TlsDir, K_IMAGE_DIRECTORY_ENTRY_TLS>;
  template <Arch arch>
  using DirLoadConfig = Dir<typename Types<arch>::LoadConfigDir, K_IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG>;

  // -----------------------------------------------------------------------
  // DirectoryDescriptor — typed view into a PE data directory
  // -----------------------------------------------------------------------
  template <typename DirTag>
  struct DirectoryDescriptor
  {
    using DirInfo = DirTag;
    const typename DirTag::Type* ptr = nullptr;
    uint32_t size = 0;
    [[nodiscard]] auto valid() const noexcept -> bool
    {
      return ptr != nullptr && size != 0;
    }
    [[nodiscard]] auto empty() const noexcept -> bool
    {
      return !valid();
    }
  };
  // -----------------------------------------------------------------------
  // Alignment helpers
  // -----------------------------------------------------------------------
  struct Align
  {
    template <typename T>
    static constexpr auto alignDown(const T value, const T factor) noexcept -> T
    {
      return value & ~(factor - 1);
    }
    template <typename T>
    static constexpr auto alignUp(const T value, const T factor) noexcept -> T
    {
      return alignDown(static_cast<T>(value - 1), factor) + factor;
    }
  };

  // -----------------------------------------------------------------------
  // Conversion helpers
  // -----------------------------------------------------------------------
  namespace detail
  {
    template <typename T>
    constexpr auto byteswap(T value) noexcept -> T
    {
      if constexpr (sizeof(T) == 2)
      {
        return static_cast<T>((value << 8) | (value >> 8));
      }
      else if constexpr (sizeof(T) == 4)
      {
        const auto v = static_cast<std::uint32_t>(value);
        return static_cast<T>(((v & 0x000000ffu) << 24) | ((v & 0x0000ff00u) << 8) |
                              ((v & 0x00ff0000u) >> 8) | ((v & 0xff000000u) >> 24));
      }
      else if constexpr (sizeof(T) == 8)
      {
        const auto v = static_cast<std::uint64_t>(value);
        return static_cast<T>(((v & 0x00000000000000ffull) << 56) | ((v & 0x000000000000ff00ull) << 40) |
                              ((v & 0x0000000000ff0000ull) << 24) | ((v & 0x00000000ff000000ull) << 8) |
                              ((v & 0x000000ff00000000ull) >> 8) | ((v & 0x0000ff0000000000ull) >> 24) |
                              ((v & 0x00ff000000000000ull) >> 40) | ((v & 0xff00000000000000ull) >> 56));
      }
      else
      {
        return value;
      }
    }

    template <std::integral T = std::int32_t, std::endian endianess = std::endian::native>
    inline auto read_integer(std::span<const std::uint8_t> data) -> std::optional<T>
    {
      if (data.size() < sizeof(T))
        return std::nullopt;
      T value{};
      std::memcpy(&value, data.data(), sizeof(T));
      if constexpr (endianess != std::endian::native)
        value = byteswap(value);
      return value;
    }
    template <std::floating_point T = float, std::endian endianess = std::endian::native>
    inline auto read_float(std::span<const std::uint8_t> data) -> std::optional<T>
    {
      if (data.size() < sizeof(T))
        return std::nullopt;
      T value{};
      std::memcpy(&value, data.data(), sizeof(T));
      if constexpr (endianess != std::endian::native)
      {
        if constexpr (sizeof(T) == sizeof(std::uint32_t))
        {
          auto bits = std::bit_cast<std::uint32_t>(value);
          bits = byteswap(bits);
          value = std::bit_cast<T>(bits);
        }
        else if constexpr (sizeof(T) == sizeof(std::uint64_t))
        {
          auto bits = std::bit_cast<std::uint64_t>(value);
          bits = byteswap(bits);
          value = std::bit_cast<T>(bits);
        }
      }
      return value;
    }
    template <typename T>
    inline auto read_struct(std::span<const std::uint8_t> data) -> std::optional<T>
    {
      static_assert(std::is_trivially_copyable_v<T>,
                    "Structs passed to nt_wrapper must be trivially copyable");
      if (data.size() < sizeof(T))
        return std::nullopt;
      T value{};
      std::memcpy(&value, data.data(), sizeof(T));
      return value;
    }
  }  // namespace detail
}  // namespace Pe