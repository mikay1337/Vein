#pragma once

#if defined(_WIN32) && !defined(VEIN_STATIC)
#if defined(VEIN_BUILDING_LIBRARY)
#define VEIN_API __declspec(dllexport)
#else
#define VEIN_API __declspec(dllimport)
#endif
#else
#define VEIN_API
#endif
