#pragma once

//
// pe_types.hpp
//
// Self-contained PE structure definitions — no dependency on winnt.h or ntimage.h.
// All structs match the Windows PE/COFF specification layout exactly.
//
#include <cstdint>
namespace Pe
{
  // -----------------------------------------------------------------------
  // Primitive aliases
  // -----------------------------------------------------------------------
  using Rva = uint32_t;
  using Ordinal = uint16_t;
  // -----------------------------------------------------------------------
  // DOS header
  // -----------------------------------------------------------------------
  struct ImageDosHeader
  {
    uint16_t e_magic;
    uint16_t e_cblp;
    uint16_t e_cp;
    uint16_t e_crlc;
    uint16_t e_cparhdr;
    uint16_t e_minalloc;
    uint16_t e_maxalloc;
    uint16_t e_ss;
    uint16_t e_sp;
    uint16_t e_csum;
    uint16_t e_ip;
    uint16_t e_cs;
    uint16_t e_lfarlc;
    uint16_t e_ovno;
    uint16_t e_res[4];  // NOLINT
    uint16_t e_oemid;
    uint16_t e_oeminfo;
    uint16_t e_res2[10];  // NOLINT
    int32_t e_lfanew;
  };
  // -----------------------------------------------------------------------
  // File header
  // -----------------------------------------------------------------------
  struct ImageFileHeader
  {
    uint16_t Machine;
    uint16_t NumberOfSections;
    uint32_t TimeDateStamp;
    uint32_t PointerToSymbolTable;
    uint32_t NumberOfSymbols;
    uint16_t SizeOfOptionalHeader;
    uint16_t Characteristics;
  };
  // -----------------------------------------------------------------------
  // Data directory
  // -----------------------------------------------------------------------
  struct ImageDataDirectory
  {
    uint32_t VirtualAddress;
    uint32_t Size;
  };
  static constexpr uint32_t K_IMAGE_NUMBEROF_DIRECTORY_ENTRIES = 16;
  // Directory entry indices
  static constexpr uint32_t K_IMAGE_DIRECTORY_ENTRY_EXPORT = 0;
  static constexpr uint32_t K_IMAGE_DIRECTORY_ENTRY_IMPORT = 1;
  static constexpr uint32_t K_IMAGE_DIRECTORY_ENTRY_RESOURCE = 2;
  static constexpr uint32_t K_IMAGE_DIRECTORY_ENTRY_EXCEPTION = 3;
  static constexpr uint32_t K_IMAGE_DIRECTORY_ENTRY_SECURITY = 4;
  static constexpr uint32_t K_IMAGE_DIRECTORY_ENTRY_BASERELOC = 5;
  static constexpr uint32_t K_IMAGE_DIRECTORY_ENTRY_DEBUG = 6;
  static constexpr uint32_t K_IMAGE_DIRECTORY_ENTRY_TLS = 9;
  static constexpr uint32_t K_IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT = 11;
  static constexpr uint32_t K_IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT = 13;
  static constexpr uint32_t K_IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG = 10;
  static constexpr uint32_t K_IMAGE_DIRECTORY_ENTRY_IAT = 12;
  static constexpr uint32_t K_IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR = 14;
  // -----------------------------------------------------------------------
  // Optional headers
  // -----------------------------------------------------------------------
  struct ImageOptionalHeader32
  {
    uint16_t Magic;
    uint8_t MajorLinkerVersion;
    uint8_t MinorLinkerVersion;
    uint32_t SizeOfCode;
    uint32_t SizeOfInitializedData;
    uint32_t SizeOfUninitializedData;
    uint32_t AddressOfEntryPoint;
    uint32_t BaseOfCode;
    uint32_t BaseOfData;
    uint32_t ImageBase;
    uint32_t SectionAlignment;
    uint32_t FileAlignment;
    uint16_t MajorOperatingSystemVersion;
    uint16_t MinorOperatingSystemVersion;
    uint16_t MajorImageVersion;
    uint16_t MinorImageVersion;
    uint16_t MajorSubsystemVersion;
    uint16_t MinorSubsystemVersion;
    uint32_t Win32VersionValue;
    uint32_t SizeOfImage;
    uint32_t SizeOfHeaders;
    uint32_t CheckSum;
    uint16_t Subsystem;
    uint16_t DllCharacteristics;
    uint32_t SizeOfStackReserve;
    uint32_t SizeOfStackCommit;
    uint32_t SizeOfHeapReserve;
    uint32_t SizeOfHeapCommit;
    uint32_t LoaderFlags;
    uint32_t NumberOfRvaAndSizes;
    ImageDataDirectory DataDirectory[K_IMAGE_NUMBEROF_DIRECTORY_ENTRIES];  // NOLINT
  };
  struct ImageOptionalHeader64
  {
    uint16_t Magic;
    uint8_t MajorLinkerVersion;
    uint8_t MinorLinkerVersion;
    uint32_t SizeOfCode;
    uint32_t SizeOfInitializedData;
    uint32_t SizeOfUninitializedData;
    uint32_t AddressOfEntryPoint;
    uint32_t BaseOfCode;
    uint64_t ImageBase;
    uint32_t SectionAlignment;
    uint32_t FileAlignment;
    uint16_t MajorOperatingSystemVersion;
    uint16_t MinorOperatingSystemVersion;
    uint16_t MajorImageVersion;
    uint16_t MinorImageVersion;
    uint16_t MajorSubsystemVersion;
    uint16_t MinorSubsystemVersion;
    uint32_t Win32VersionValue;
    uint32_t SizeOfImage;
    uint32_t SizeOfHeaders;
    uint32_t CheckSum;
    uint16_t Subsystem;
    uint16_t DllCharacteristics;
    uint64_t SizeOfStackReserve;
    uint64_t SizeOfStackCommit;
    uint64_t SizeOfHeapReserve;
    uint64_t SizeOfHeapCommit;
    uint32_t LoaderFlags;
    uint32_t NumberOfRvaAndSizes;
    ImageDataDirectory DataDirectory[K_IMAGE_NUMBEROF_DIRECTORY_ENTRIES];  // NOLINT
  };
  // Subsystem values
  static constexpr uint16_t K_IMAGE_SUBSYSTEM_UNKNOWN = 0;
  static constexpr uint16_t K_IMAGE_SUBSYSTEM_NATIVE = 1;
  static constexpr uint16_t K_IMAGE_SUBSYSTEM_WINDOWS_GUI = 2;
  static constexpr uint16_t K_IMAGE_SUBSYSTEM_WINDOWS_CUI = 3;
  // DllCharacteristics values
  static constexpr uint16_t K_IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040;
  static constexpr uint16_t K_IMAGE_DLLCHARACTERISTICS_NX_COMPAT = 0x0100;
  static constexpr uint16_t K_IMAGE_DLLCHARACTERISTICS_NO_SEH = 0x0400;
  static constexpr uint16_t K_IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE = 0x8000;
  // Machine types
  static constexpr uint16_t K_IMAGE_FILE_MACHINE_I386 = 0x014c;
  static constexpr uint16_t K_IMAGE_FILE_MACHINE_AMD64 = 0x8664;
  static constexpr uint16_t K_IMAGE_FILE_MACHINE_ARM64 = 0xAA64;
  // FileHeader characteristics
  static constexpr uint16_t K_IMAGE_FILE_RELOCS_STRIPPED = 0x0001;
  static constexpr uint16_t K_IMAGE_FILE_EXECUTABLE_IMAGE = 0x0002;
  static constexpr uint16_t K_IMAGE_FILE_LARGE_ADDRESS_AWARE = 0x0020;
  static constexpr uint16_t K_IMAGE_FILE_32BIT_MACHINE = 0x0100;
  static constexpr uint16_t K_IMAGE_FILE_DLL = 0x2000;
  // -----------------------------------------------------------------------
  // NT headers
  // -----------------------------------------------------------------------
  struct ImageNtHeaders32
  {
    uint32_t Signature;
    ImageFileHeader FileHeader;
    ImageOptionalHeader32 OptionalHeader;
  };
  struct ImageNtHeaders64
  {
    uint32_t Signature;
    ImageFileHeader FileHeader;
    ImageOptionalHeader64 OptionalHeader;
  };
  // -----------------------------------------------------------------------
  // Section header
  // -----------------------------------------------------------------------
  static constexpr uint32_t kImageSizeOfShortName = 8;
  struct ImageSectionHeader
  {
    uint8_t Name[kImageSizeOfShortName];  // NOLINT
    union
    {
      uint32_t PhysicalAddress;
      uint32_t VirtualSize;
    } Misc;
    uint32_t VirtualAddress;
    uint32_t SizeOfRawData;
    uint32_t PointerToRawData;
    uint32_t PointerToRelocations;
    uint32_t PointerToLinenumbers;
    uint16_t NumberOfRelocations;
    uint16_t NumberOfLinenumbers;
    uint32_t Characteristics;
  };
  // K_IMAGE_FIRST_SECTION equivalent (inline free function)
  inline auto imageFirstSection(const ImageNtHeaders32* ntHdr) noexcept -> const ImageSectionHeader*
  {
    if (!ntHdr)
    {
      return nullptr;
    }
    return reinterpret_cast<const ImageSectionHeader*>(
        reinterpret_cast<const uint8_t*>(&ntHdr->OptionalHeader) +
        ntHdr->FileHeader.SizeOfOptionalHeader);  // NOLINT
  }
  inline auto imageFirstSection(const ImageNtHeaders64* ntHdr) noexcept -> const ImageSectionHeader*
  {
    if (!ntHdr)
    {
      return nullptr;
    }
    return reinterpret_cast<const ImageSectionHeader*>(
        reinterpret_cast<const uint8_t*>(&ntHdr->OptionalHeader) +
        ntHdr->FileHeader.SizeOfOptionalHeader);  // NOLINT
  }

  // -----------------------------------------------------------------------
  // Import descriptors
  // -----------------------------------------------------------------------
  struct ImageImportDescriptor
  {
    union
    {
      uint32_t Characteristics;
      uint32_t OriginalFirstThunk;
    };
    uint32_t TimeDateStamp;
    uint32_t ForwarderChain;
    uint32_t Name;
    uint32_t FirstThunk;
  };
  struct ImageImportByName
  {
    uint16_t Hint;
    char Name[1];  // NOLINT
  };
  struct ImageThunkData32
  {
    union
    {
      uint32_t ForwarderString;
      uint32_t Function;
      uint32_t Ordinal;
      uint32_t AddressOfData;
    } u1;
  };
  struct ImageThunkData64
  {
    union
    {
      uint64_t ForwarderString;
      uint64_t Function;
      uint64_t Ordinal;
      uint64_t AddressOfData;
    } u1;
  };

  // -----------------------------------------------------------------------
  // Delay-load descriptor
  // -----------------------------------------------------------------------
  struct ImageDelayloadDescriptor
  {
    union
    {
      uint32_t AllAttributes;
      struct
      {
        uint32_t RvaBased : 1;
        uint32_t ReservedAttributes : 31;
      } Bits;
    } Attributes;
    uint32_t DllNameRVA;
    uint32_t ModuleHandleRVA;
    uint32_t ImportAddressTableRVA;
    uint32_t ImportNameTableRVA;
    uint32_t BoundImportAddressTableRVA;
    uint32_t UnloadInformationTableRVA;
    uint32_t TimeDateStamp;
  };
  // -----------------------------------------------------------------------
  // Bound import descriptors
  // -----------------------------------------------------------------------
  struct ImageBoundImportDescriptor
  {
    uint32_t TimeDateStamp;
    uint16_t OffsetModuleName;
    uint16_t NumberOfModuleForwarderRefs;
  };
  struct ImageBoundForwarderRef
  {
    uint32_t TimeDateStamp;
    uint16_t OffsetModuleName;
    uint16_t Reserved;
  };

  // -----------------------------------------------------------------------
  // Export directory
  // -----------------------------------------------------------------------
  struct ImageExportDirectory
  {
    uint32_t Characteristics;
    uint32_t TimeDateStamp;
    uint16_t MajorVersion;
    uint16_t MinorVersion;
    uint32_t Name;
    uint32_t Base;
    uint32_t NumberOfFunctions;
    uint32_t NumberOfNames;
    uint32_t AddressOfFunctions;
    uint32_t AddressOfNames;
    uint32_t AddressOfNameOrdinals;
  };
  // -----------------------------------------------------------------------
  // Base relocation
  // -----------------------------------------------------------------------
  struct ImageBaseRelocation
  {
    uint32_t VirtualAddress;
    uint32_t SizeOfBlock;
  };
  // Relocation type constants
  static constexpr uint16_t K_IMAGE_REL_BASED_ABSOLUTE = 0;
  static constexpr uint16_t K_IMAGE_REL_BASED_HIGH = 1;
  static constexpr uint16_t K_IMAGE_REL_BASED_LOW = 2;
  static constexpr uint16_t K_IMAGE_REL_BASED_HIGHLOW = 3;
  static constexpr uint16_t K_IMAGE_REL_BASED_HIGHADJ = 4;
  static constexpr uint16_t K_IMAGE_REL_BASED_DIR64 = 10;

  // -----------------------------------------------------------------------
  // TLS directory
  // -----------------------------------------------------------------------
  using FnImageTlsCallback = void (*)(void* /*DllHandle*/, uint32_t /*Reason*/, void* /*Reserved*/);
  struct ImageTlsDirectory32
  {
    uint32_t StartAddressOfRawData;
    uint32_t EndAddressOfRawData;
    uint32_t AddressOfIndex;
    uint32_t AddressOfCallBacks;
    uint32_t SizeOfZeroFill;
    union
    {
      uint32_t Characteristics;
      struct
      {
        uint32_t Reserved0 : 20;
        uint32_t Alignment : 4;
        uint32_t Reserved1 : 8;
      } Bits;
    };
  };
  struct ImageTlsDirectory64
  {
    uint64_t StartAddressOfRawData;
    uint64_t EndAddressOfRawData;
    uint64_t AddressOfIndex;
    uint64_t AddressOfCallBacks;
    uint32_t SizeOfZeroFill;
    union
    {
      uint32_t Characteristics;
      struct
      {
        uint32_t Reserved0 : 20;
        uint32_t Alignment : 4;
        uint32_t Reserved1 : 8;
      } Bits;
    };
  };

  // -----------------------------------------------------------------------
  // Load config directory
  // -----------------------------------------------------------------------
  struct ImageLoadConfigDirectory32
  {
    uint32_t Size;
    uint32_t TimeDateStamp;
    uint16_t MajorVersion;
    uint16_t MinorVersion;
    uint32_t GlobalFlagsClear;
    uint32_t GlobalFlagsSet;
    uint32_t CriticalSectionDefaultTimeout;
    uint32_t DeCommitFreeBlockThreshold;
    uint32_t DeCommitTotalFreeThreshold;
    uint32_t LockDeviceQueue;
    uint32_t MaximumAllocationSize;
    uint32_t VirtualMemoryThreshold;
    uint32_t ProcessAffinityMask;
    uint32_t ProcessHeapFlags;
    uint16_t CsdVersion;
    uint16_t DependentLoadFlags;
    uint32_t EditList;
    uint32_t SecurityCookie;
    uint32_t SEHandlerTable;
    uint32_t SEHandlerCount;
    uint32_t GuardCFFunctionTable;
    uint32_t GuardCFFunctionCount;
    uint32_t GuardFlags;
  };
  struct ImageLoadConfigDirectory64
  {
    uint32_t Size;
    uint32_t TimeDateStamp;
    uint16_t MajorVersion;
    uint16_t MinorVersion;
    uint32_t GlobalFlagsClear;
    uint32_t GlobalFlagsSet;
    uint32_t CriticalSectionDefaultTimeout;
    uint64_t DeCommitFreeBlockThreshold;
    uint64_t DeCommitTotalFreeThreshold;
    uint64_t LockDeviceQueue;
    uint64_t MaximumAllocationSize;
    uint64_t VirtualMemoryThreshold;
    uint64_t ProcessAffinityMask;
    uint32_t ProcessHeapFlags;
    uint16_t CsdVersion;
    uint16_t DependentLoadFlags;
    uint64_t EditList;
    uint64_t SecurityCookie;
    uint64_t SEHandlerTable;
    uint64_t SEHandlerCount;
    uint64_t GuardCFFunctionTable;
    uint64_t GuardCFFunctionCount;
    uint32_t GuardFlags;
  };
  static_assert(offsetof(ImageLoadConfigDirectory32, SecurityCookie) == 60, "SecurityCookie(x86) offset");
  static_assert(offsetof(ImageLoadConfigDirectory64, SecurityCookie) == 88, "SecurityCookie(x64) offset");
  // -----------------------------------------------------------------------
  // Debug directory
  // -----------------------------------------------------------------------
  static constexpr uint32_t K_IMAGE_DEBUG_TYPE_CODEVIEW = 2;
  struct ImageDebugDirectory
  {
    uint32_t Characteristics;
    uint32_t TimeDateStamp;
    uint16_t MajorVersion;
    uint16_t MinorVersion;
    uint32_t Type;
    uint32_t SizeOfData;
    uint32_t AddressOfRawData;
    uint32_t PointerToRawData;
  };
  // -----------------------------------------------------------------------
  // GUID (needed by CodeView PDB 7.0)
  // -----------------------------------------------------------------------
  struct PeGuid
  {
    uint32_t Data1;
    uint16_t Data2;
    uint16_t Data3;
    uint8_t Data4[8];  // NOLINT
  };
  
}  // namespace Pe