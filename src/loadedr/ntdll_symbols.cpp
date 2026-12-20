// Host-side PDB resolution of internal ntdll symbols (see ntdll_symbols.hpp).
//
// Nothing here writes to the target: the PDB identity is read out of the
// target's ntdll headers, the PDB itself is opened/parsed host-side, and the
// resulting RVAs are handed to the in-target stub, whose own gate re-validates
// the handler prologue before calling it.

#include "vein/loadedr/ntdll_symbols.hpp"

#include <Windows.h>
#include <winhttp.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <mutex>
#include <optional>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "vein/process/memory.hpp"

#if VEIN_ENABLE_PEPDB
#include <pdbview/pdbview.hpp>
#endif

#pragma comment(lib, "winhttp.lib")

namespace vein::loadedr
{

namespace
{

constexpr std::uint32_t k_debug_dir_index = 6;
constexpr std::uint32_t k_codeview_type = 2;
constexpr const char* k_symbol_server = "https://msdl.microsoft.com/download/symbols";
constexpr const char* k_public_name = "LdrpHandleTlsData";
constexpr const char* k_list_name = "LdrpTlsList";
// M9 C2: loader-side rollback helper. The releaser is internal and never
// exported; its prologue is gated alongside the handler so a mismatched build
// can never be called.
constexpr const char* k_release_name = "LdrpReleaseTlsEntry";

// PDB identity read from the RSDS record.
struct PdbIdentity
{
  std::string name{};
  std::uint32_t age{0};
  std::uint8_t guid[16]{};
};

// Symbol-server key: GUID in the RSDS byte order (fields 1..3 little-endian
// printed MSB-first, data4 in file order) followed by the age in decimal.
auto symbol_key(const PdbIdentity& id) -> std::string
{
  char buf[64]{};
  std::snprintf(buf, sizeof(buf), "%08X%04X%04X",
                static_cast<unsigned>(id.guid[0] | (id.guid[1] << 8)) | (static_cast<unsigned>(id.guid[2]) << 16) |
                    (static_cast<unsigned>(id.guid[3]) << 24),
                static_cast<unsigned>(id.guid[4] | (id.guid[5] << 8)),
                static_cast<unsigned>(id.guid[6] | (id.guid[7] << 8)));
  std::string key = buf;
  for (int i = 8; i < 16; ++i)
  {
    char b[3]{};
    std::snprintf(b, sizeof(b), "%02X", id.guid[i]);
    key += b;
  }
  key += std::to_string(id.age);
  return key;
}

template <class T>
auto read_remote(const RemoteMemory& mem, std::uintptr_t address, T& out) -> bool
{
  return mem.read(address, &out, sizeof(T)).success();
}

auto read_remote_bytes(const RemoteMemory& mem, std::uintptr_t address, void* buffer, std::size_t size) -> bool
{
  return mem.read(address, buffer, size).success();
}

// Minimal remote PE section lookup: RVA -> RVA is all we need for the debug
// directory, but the CodeView payload lives in a section, so we resolve the
// remote address of a section-backed RVA.
struct RemoteHeaders
{
  std::uint32_t e_lfanew{0};
  std::uint16_t machine{0};
  std::uint16_t number_of_sections{0};
  std::uint16_t optional_size{0};
  bool pe64{false};
  std::uint32_t size_of_image{0};
  std::uintptr_t section_table{0};
};

auto read_remote_headers(const RemoteMemory& mem, std::uintptr_t base) -> std::optional<RemoteHeaders>
{
  RemoteHeaders h{};
  if (!read_remote(mem, base + 0x3C, h.e_lfanew) || h.e_lfanew == 0 || h.e_lfanew > 0x1000)
    return std::nullopt;

  const std::uintptr_t nt = base + h.e_lfanew;
  std::uint8_t sig[4]{};
  if (!read_remote_bytes(mem, nt, sig, sizeof(sig)) || sig[0] != 'P' || sig[1] != 'E' || sig[2] != 0 || sig[3] != 0)
    return std::nullopt;

  if (!read_remote(mem, nt + 4, h.machine) || !read_remote(mem, nt + 6, h.number_of_sections) ||
      !read_remote(mem, nt + 20, h.optional_size))
    return std::nullopt;

  std::uint16_t magic = 0;
  if (!read_remote(mem, nt + 24, magic))
    return std::nullopt;
  h.pe64 = magic == 0x20B;
  if (!read_remote(mem, nt + 24 + 0x38, h.size_of_image))  // SizeOfImage, same offset both widths
    return std::nullopt;
  h.section_table = nt + 24 + h.optional_size;
  return h;
}

// Maps a section-backed RVA to a remote address. Header RVAs map directly.
auto remote_rva_to_address(const RemoteMemory& mem, std::uintptr_t base, const RemoteHeaders& h, std::uint32_t rva)
    -> std::optional<std::uintptr_t>
{
  for (std::uint16_t i = 0; i < h.number_of_sections; ++i)
  {
    const std::uintptr_t sec = h.section_table + static_cast<std::uintptr_t>(i) * 40;
    std::uint32_t virtual_size = 0;
    std::uint32_t virtual_address = 0;
    if (!read_remote(mem, sec + 8, virtual_size) || !read_remote(mem, sec + 12, virtual_address))
      return std::nullopt;
    const std::uint32_t span = virtual_size != 0 ? virtual_size : 0;
    if (rva >= virtual_address && rva < virtual_address + span)
      return base + rva;
  }
  return std::nullopt;
}

// Reads the CodeView RSDS record: name + GUID + age.
auto read_pdb_identity(const RemoteMemory& mem, std::uintptr_t base, const RemoteHeaders& h)
    -> std::optional<PdbIdentity>
{
  const std::uintptr_t nt = base + h.e_lfanew;
  const std::uintptr_t dirs = nt + 24 + (h.pe64 ? 112 : 96);
  std::uint32_t debug_rva = 0;
  std::uint32_t debug_size = 0;
  if (!read_remote(mem, dirs + k_debug_dir_index * 8, debug_rva) ||
      !read_remote(mem, dirs + k_debug_dir_index * 8 + 4, debug_size) || debug_rva == 0 || debug_size == 0)
    return std::nullopt;

  const auto debug_addr = remote_rva_to_address(mem, base, h, debug_rva);
  if (!debug_addr)
    return std::nullopt;

  constexpr std::uint32_t k_entry_size = 28;
  for (std::uint32_t i = 0; i < debug_size / k_entry_size; ++i)
  {
    std::uint32_t type = 0;
    std::uint32_t data_size = 0;
    std::uint32_t data_rva = 0;
    const std::uintptr_t entry = *debug_addr + static_cast<std::uintptr_t>(i) * k_entry_size;
    if (!read_remote(mem, entry + 12, type) || !read_remote(mem, entry + 16, data_size) ||
        !read_remote(mem, entry + 20, data_rva))
      return std::nullopt;
    if (type != k_codeview_type || data_size < 24 || data_rva == 0)
      continue;

    const auto payload_addr = remote_rva_to_address(mem, base, h, data_rva);
    if (!payload_addr)
      continue;

    std::vector<std::uint8_t> payload(std::min<std::uint32_t>(data_size, 1024));
    if (!read_remote_bytes(mem, *payload_addr, payload.data(), payload.size()))
      continue;
    if (std::memcmp(payload.data(), "RSDS", 4) != 0)
      continue;

    PdbIdentity id{};
    std::memcpy(id.guid, payload.data() + 4, 16);
    std::memcpy(&id.age, payload.data() + 20, 4);
    const auto* name = reinterpret_cast<const char*>(payload.data() + 24);
    const auto name_len = strnlen(name, payload.size() - 24);
    if (name_len == 0)
      continue;
    // Keep only the file name; the recorded path is the build machine's.
    std::string_view full(name, name_len);
    const auto slash = full.find_last_of("\\/");
    id.name = std::string(slash == std::string_view::npos ? full : full.substr(slash + 1));
    return id;
  }
  return std::nullopt;
}

// --- symbol path ----------------------------------------------------------

struct SymbolPath
{
  std::string cache{};
  std::string server{};
};

auto parse_symbol_path(std::string_view path) -> SymbolPath
{
  SymbolPath out{};
  std::vector<std::string> parts;
  std::size_t begin = 0;
  while (begin <= path.size())
  {
    const auto sep = path.find('*', begin);
    parts.emplace_back(path.substr(begin, sep == std::string_view::npos ? std::string::npos : sep - begin));
    if (sep == std::string_view::npos)
      break;
    begin = sep + 1;
  }
  // Accepted forms: "<cache>", "cache*<cache>", "srv*<cache>*<server>",
  // "srv*<server>" (cache defaults to the standard directory).
  if (!parts.empty() && parts[0] == "srv")
  {
    if (parts.size() >= 3)
    {
      out.cache = parts[1];
      out.server = parts[2];
    }
    else if (parts.size() == 2)
    {
      out.server = parts[1];
    }
  }
  else if (!parts.empty() && parts[0] == "cache")
  {
    if (parts.size() >= 2)
      out.cache = parts[1];
  }
  else if (!parts.empty())
  {
    out.cache = parts[0];
  }
  return out;
}

auto env_var(const wchar_t* name) -> std::string
{
  const DWORD len = ::GetEnvironmentVariableW(name, nullptr, 0);
  if (len == 0)
    return {};
  std::wstring value(len, L'\0');
  const DWORD got = ::GetEnvironmentVariableW(name, value.data(), len);
  if (got == 0)
    return {};
  value.resize(got);
  std::string narrow;
  narrow.reserve(value.size());
  for (wchar_t c : value)
    narrow.push_back(static_cast<char>(c & 0xFF));
  return narrow;
}

auto ensure_dir(const std::string& path) -> bool
{
  if (path.empty())
    return false;
  std::error_code ec;
  std::filesystem::create_directories(path, ec);
  return std::filesystem::is_directory(path, ec);
}

auto exists_file(const std::string& path) -> bool
{
  std::error_code ec;
  return !path.empty() && std::filesystem::is_regular_file(path, ec);
}

// Downloads `url` to `dest` with bounded timeouts. URLDownloadToFileW has no
// timeout at all, so a slow or hostile symbol server could hang the host
// forever (P1-6); WinHTTP lets every phase be bounded. The body is written to
// `dest.part` and renamed only on success, so a partial file can never be
// mistaken for a cached PDB.
auto download(const std::string& url, const std::string& dest) -> bool
{
  const auto wide = [](std::string_view s) {
    std::wstring w;
    w.reserve(s.size());
    for (char c : s)
      w.push_back(static_cast<wchar_t>(static_cast<unsigned char>(c)));
    return w;
  };
  if (!ensure_dir(std::filesystem::path(dest).parent_path().string()))
    return false;
  const std::wstring wurl = wide(url);
  const std::wstring wdest = wide(dest);
  const std::wstring wpart = wdest + L".part";
  ::DeleteFileW(wpart.c_str());

  URL_COMPONENTS parts{};
  parts.dwStructSize = sizeof(parts);
  parts.dwSchemeLength = static_cast<DWORD>(-1);
  parts.dwHostNameLength = static_cast<DWORD>(-1);
  parts.dwUrlPathLength = static_cast<DWORD>(-1);
  parts.dwExtraInfoLength = static_cast<DWORD>(-1);
  if (!::WinHttpCrackUrl(wurl.c_str(), 0, 0, &parts))
    return false;
  const std::wstring host(parts.lpszHostName, parts.dwHostNameLength);
  std::wstring path(parts.lpszUrlPath, parts.dwUrlPathLength);
  if (parts.lpszExtraInfo != nullptr && parts.dwExtraInfoLength != 0)
    path.append(parts.lpszExtraInfo, parts.dwExtraInfoLength);
  if (host.empty() || path.empty())
    return false;

  HINTERNET session = ::WinHttpOpen(L"Vein/1.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME,
                                    WINHTTP_NO_PROXY_BYPASS, 0);
  if (session == nullptr)
    return false;
  // resolve, connect, send, receive (ms): a stalled server cannot pin the host.
  (void)::WinHttpSetTimeouts(session, 5000, 5000, 10000, 30000);
  const auto port = parts.nPort != 0 ? parts.nPort : INTERNET_DEFAULT_HTTPS_PORT;
  HINTERNET connect = ::WinHttpConnect(session, host.c_str(), static_cast<INTERNET_PORT>(port), 0);
  HINTERNET request = nullptr;
  if (connect != nullptr)
    request = ::WinHttpOpenRequest(connect, L"GET", path.c_str(), nullptr, WINHTTP_NO_REFERER,
                                   WINHTTP_DEFAULT_ACCEPT_TYPES,
                                   parts.nScheme == INTERNET_SCHEME_HTTPS ? WINHTTP_FLAG_SECURE : 0);

  bool ok = request != nullptr &&
            ::WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
            ::WinHttpReceiveResponse(request, nullptr);
  if (ok)
  {
    DWORD status = 0;
    DWORD status_len = sizeof(status);
    ok = ::WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                               WINHTTP_HEADER_NAME_BY_INDEX, &status, &status_len, WINHTTP_NO_HEADER_INDEX) &&
         status == 200;
  }
  if (ok)
  {
    std::FILE* file = nullptr;
    if (::_wfopen_s(&file, wpart.c_str(), L"wb") != 0)
      file = nullptr;
    ok = file != nullptr;
    std::vector<char> buffer(64 * 1024);
    while (ok)
    {
      DWORD read = 0;
      if (!::WinHttpReadData(request, buffer.data(), static_cast<DWORD>(buffer.size()), &read))
        ok = false;
      else if (read == 0)
        break;  // end of body
      else if (std::fwrite(buffer.data(), 1, read, file) != read)
        ok = false;
    }
    if (file != nullptr)
      std::fclose(file);
  }
  if (request != nullptr)
    ::WinHttpCloseHandle(request);
  if (connect != nullptr)
    ::WinHttpCloseHandle(connect);
  ::WinHttpCloseHandle(session);

  if (!ok)
  {
    ::DeleteFileW(wpart.c_str());
    return false;
  }
  if (!::MoveFileExW(wpart.c_str(), wdest.c_str(), MOVEFILE_REPLACE_EXISTING))
  {
    ::DeleteFileW(wpart.c_str());
    return false;
  }
  return exists_file(dest);
}

// Locates the PDB for `id`, downloading it when a symbol server is configured.
auto locate_pdb(const PdbIdentity& id) -> std::string
{
  const auto path = parse_symbol_path(symbol_path());
  const std::string cache = path.cache.empty() ? symbol_cache_dir() : path.cache;
  const std::string server = path.server.empty() ? k_symbol_server : path.server;
  const std::string key = symbol_key(id);

  // Symbol-server layout: <cache>\<name>\<key>\<name>
  const std::string cached = (std::filesystem::path(cache) / id.name / key / id.name).string();
  const auto wide = [](const std::string& s) {
    std::wstring w;
    for (char c : s)
      w.push_back(static_cast<wchar_t>(static_cast<unsigned char>(c)));
    return w;
  };
  // A cached file is only trusted when it is really the PDB the target's
  // CodeView record names: a partial download or a file for another build must
  // not feed RVAs to the resolver (P1-6).
  if (exists_file(cached))
  {
    if (pdb_matches_identity(cached, id.guid))
      return cached;
    ::DeleteFileW(wide(cached).c_str());
  }

  if (!ensure_dir(cache))
    return {};

  const std::string url = server + "/" + id.name + "/" + key + "/" + id.name;
  if (download(url, cached))
  {
    if (pdb_matches_identity(cached, id.guid))
      return cached;
    // Wrong file (truncated, wrong server content): never reuse it.
    ::DeleteFileW(wide(cached).c_str());
  }
  return {};
}

// --- process-wide resolution cache ----------------------------------------
// Each ManualMap injection asks for the same two symbols. Without caching the
// symbol server would be consulted (and the PDB re-parsed) on every call,
// which dominates stress tests. Key: PDB identity (name + age); the cache
// stores RVAs so a second target can reuse the same PDB.
struct CachedSymbols
{
  std::uint32_t handle_tls_rva{0};
  std::uint32_t tls_list_rva{0};
  std::uint32_t release_tls_rva{0};
  bool unresolved{false};
};

// Keyed by the full PDB identity (GUID + age), not just name + age: two
// different ntdll builds can share a PDB file name and an age. The map is
// guarded because injections may run from several host threads at once.
auto symbol_cache() -> std::unordered_map<std::string, CachedSymbols>&
{
  static std::unordered_map<std::string, CachedSymbols> cache;
  return cache;
}

auto symbol_cache_lock() -> std::mutex&
{
  static std::mutex lock;
  return lock;
}

// Returns a copy: a reference into the map could dangle if another thread
// inserts while the caller still uses it.
auto find_cached(const PdbIdentity& id) -> std::optional<CachedSymbols>
{
  auto& cache = symbol_cache();
  std::lock_guard<std::mutex> guard(symbol_cache_lock());
  const auto it = cache.find(symbol_key(id));
  if (it == cache.end())
    return std::nullopt;
  return it->second;
}

void store_cached(const PdbIdentity& id, std::uint32_t handle_rva, std::uint32_t list_rva, std::uint32_t release_rva,
                  bool unresolved)
{
  CachedSymbols entry{};
  entry.handle_tls_rva = handle_rva;
  entry.tls_list_rva = list_rva;
  entry.release_tls_rva = release_rva;
  entry.unresolved = unresolved;
  auto& cache = symbol_cache();
  std::lock_guard<std::mutex> guard(symbol_cache_lock());
  // The cache is an optimisation, not state: a handful of ntdll identities is
  // all it should ever hold. Bound it so a long-lived host resolving many
  // builds cannot grow without limit (P3-3); dropping entries only costs a
  // re-resolve.
  constexpr std::size_t k_max_cached_identities = 64;
  if (cache.size() >= k_max_cached_identities)
    cache.clear();
  cache[symbol_key(id)] = entry;
}

#if VEIN_ENABLE_PEPDB

// ntdll's x86 build decorates internal symbols (`_LdrpHandleTlsData@4`); the
// x64 build does not. Accept the plain name, the C decoration, or the stdcall
// decoration with any parameter byte count.
auto name_matches(std::string_view symbol, std::string_view plain) -> bool
{
  if (symbol == plain)
    return true;
  if (symbol.size() == plain.size() + 1 && symbol[0] == '_' && symbol.substr(1) == plain)
    return true;
  if (symbol.size() > plain.size() + 2 && symbol[0] == '_' && symbol[1] != '_' &&
      symbol.substr(1, plain.size()) == plain && symbol[plain.size() + 1] == '@')
  {
    // Everything after '@' must be digits (parameter byte count).
    const auto tail = symbol.substr(plain.size() + 2);
    return !tail.empty() && std::all_of(tail.begin(), tail.end(), [](char c) {
      return c >= '0' && c <= '9';
    });
  }
  return false;
}

// Finds the RVA of `plain` in the PDB, preferring public symbols.
auto lookup_symbol(const pdbview::PdbView& pdb, std::string_view plain) -> std::optional<std::uint32_t>
{
  auto scan = [&](pdbview::Result<std::vector<pdbview::Symbol>> symbols) -> std::optional<std::uint32_t> {
    if (!symbols)
      return std::nullopt;
    for (const auto& symbol : *symbols)
    {
      if (!symbol.rva)
        continue;
      if (name_matches(symbol.name, plain))
        return *symbol.rva;
    }
    return std::nullopt;
  };

  if (auto rva = scan(pdb.public_symbols()))
    return rva;
  if (auto rva = scan(pdb.module_symbols()))
    return rva;
  return scan(pdb.global_symbols());
}

auto open_pdb(const std::string& path, pdbview::PdbFile& file, pdbview::PdbView& view) -> bool
{
  auto opened = pdbview::PdbFile::open(path);
  if (!opened)
    return false;
  file = std::move(*opened);
  view = file.view();
  return view.info().version != 0;
}

#endif  // VEIN_ENABLE_PEPDB

}  // namespace

auto pdb_matches_identity(const std::string& path, const std::uint8_t guid[16]) -> bool
{
#if VEIN_ENABLE_PEPDB
  if (path.empty() || guid == nullptr)
    return false;
  auto file = pdbview::PdbFile::open(std::filesystem::path(path));
  if (!file)
    return false;
  const auto& info = file.value().view().info();
  std::uint32_t data1 = 0;
  std::uint16_t data2 = 0;
  std::uint16_t data3 = 0;
  std::memcpy(&data1, guid, sizeof(data1));
  std::memcpy(&data2, guid + 4, sizeof(data2));
  std::memcpy(&data3, guid + 6, sizeof(data3));
  return info.guid.data1 == data1 && info.guid.data2 == data2 && info.guid.data3 == data3 &&
         std::memcmp(info.guid.data4.data(), guid + 8, 8) == 0;
#else
  (void)path;
  (void)guid;
  return false;  // no PDB parser compiled in: nothing can be verified
#endif
}


auto symbol_cache_dir() -> std::string
{
  const std::string local = env_var(L"LOCALAPPDATA");
  const std::filesystem::path base =
      local.empty() ? std::filesystem::temp_directory_path() : std::filesystem::path(local);
  return (base / "Vein" / "symbols").string();
}

auto symbol_path() -> std::string
{
  std::string path = env_var(L"VEIN_NT_SYMBOL_PATH");
  if (path.empty())
    path = env_var(L"_NT_SYMBOL_PATH");
  if (path.empty())
    path = std::string("srv*") + symbol_cache_dir() + "*" + k_symbol_server;
  return path;
}

auto resolve_ntdll_tls_symbols(Process& process, const RemoteMemory& mem, std::uintptr_t ntdll_base,
                               std::uint64_t ntdll_size) -> NtdllTlsSymbols
{
  NtdllTlsSymbols out{};
  (void)process;

  const auto headers = read_remote_headers(mem, ntdll_base);
  if (!headers)
    return out;

  const auto identity = read_pdb_identity(mem, ntdll_base, *headers);
  if (!identity)
    return out;
  out.pdb_name = identity->name;
  out.pdb_age = identity->age;
  std::memcpy(out.pdb_guid, identity->guid, sizeof(out.pdb_guid));

  if (const auto cached = find_cached(*identity))
  {
    if (cached->unresolved)
      return out;
    out.handle_tls_rva = cached->handle_tls_rva;
    out.tls_list_rva = cached->tls_list_rva;
    out.release_tls_rva = cached->release_tls_rva;
    std::uint64_t probe = 0;
    if (read_remote(mem, ntdll_base + out.handle_tls_rva, probe))
      out.handle_prologue = probe;
    probe = 0;
    if (out.release_tls_rva != 0 && read_remote(mem, ntdll_base + out.release_tls_rva, probe))
      out.release_prologue = probe;
    return out;
  }

#if VEIN_ENABLE_PEPDB
  const auto pdb_path = locate_pdb(*identity);
  if (pdb_path.empty())
  {
    store_cached(*identity, 0, 0, 0, true);
    return out;
  }

  pdbview::PdbFile file;
  pdbview::PdbView view;
  if (!open_pdb(pdb_path, file, view))
  {
    store_cached(*identity, 0, 0, 0, true);
    return out;
  }

  out.pdb_signature = view.info().signature;

  // Adoption (handler + list head) keeps its previous contract: resolve it
  // whenever the PDB has both symbols. The rollback releaser is resolved
  // alongside but is independent -- a PDB that lacks it must not disable
  // loader-owned TLS adoption, only the rollback gate.
  const auto handle = lookup_symbol(view, k_public_name);
  const auto list = lookup_symbol(view, k_list_name);
  if (!handle || !list || *handle >= ntdll_size || *list >= ntdll_size)
  {
    store_cached(*identity, 0, 0, 0, true);
    return out;
  }

  out.handle_tls_rva = *handle;
  out.tls_list_rva = *list;
  if (const auto release = lookup_symbol(view, k_release_name); release && *release < ntdll_size)
    out.release_tls_rva = *release;
  store_cached(*identity, *handle, *list, out.release_tls_rva, false);

  // The in-target gate compares these bytes against the in-memory prologues;
  // read them from the target so the gate compares like with like.
  std::uint64_t probe = 0;
  if (read_remote(mem, ntdll_base + *handle, probe))
    out.handle_prologue = probe;
  if (out.release_tls_rva != 0)
  {
    probe = 0;
    if (read_remote(mem, ntdll_base + out.release_tls_rva, probe))
      out.release_prologue = probe;
  }
#else
  store_cached(*identity, 0, 0, 0, true);
  (void)ntdll_base;
  (void)ntdll_size;
#endif

  return out;
}

auto loader_tls_gate_ready(const NtdllTlsSymbols& symbols, std::uint64_t ntdll_size) -> bool
{
  if (ntdll_size == 0)
    return false;
  if (symbols.handle_tls_rva == 0 || symbols.handle_tls_rva >= ntdll_size)
    return false;
  if (symbols.tls_list_rva == 0 || symbols.tls_list_rva >= ntdll_size)
    return false;
  if (symbols.release_tls_rva == 0 || symbols.release_tls_rva >= ntdll_size)
    return false;
  // Both code prologues must have been read back from the target: an empty
  // prologue means the symbol table and the live module disagree.
  return symbols.handle_prologue != 0 && symbols.release_prologue != 0;
}

}  // namespace vein::loadedr
