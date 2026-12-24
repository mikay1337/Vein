# Thirdparty entry point. Each vendored dependency is added only when the
# consumer needs it, so unrelated builds stay cheap.
#
# pepdb (https://github.com/mikay1337/pepdb) is vendored under pepdb/ and
# provides `peview` (PE parsing) plus `pdbview` (PDB 7.0 / MSF parsing). Vein
# uses pdbview to resolve internal ntdll symbols such as LdrpHandleTlsData and
# LdrpTlsList from the target's own PDB instead of a hard-coded RVA table.

# peview (PE parsing) is a core dependency of vein::Image, so pepdb is always
# configured; pdbview is only linked when VEIN_ENABLE_PEPDB is ON.
set(PEPDB_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(PEPDB_BUILD_FUZZERS OFF CACHE BOOL "" FORCE)
add_subdirectory(pepdb EXCLUDE_FROM_ALL)
