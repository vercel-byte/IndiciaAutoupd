#pragma once

#include "core/roblox/security/xorstr.hpp"

#ifndef INDICIA_VERSION
#define INDICIA_VERSION "1.2.3"
#endif

namespace ModuleInfo
{
// Executor & branding identity
inline const char* ExecutorName = XORSTR_STATIC("Indicia");
inline constexpr const wchar_t* ExecutorNameW = L"Indicia";
inline const char* BrandTitle = XORSTR_STATIC("INDICIA");
inline constexpr const char* Version = INDICIA_VERSION;
inline constexpr const char* VersionLabel = "v" INDICIA_VERSION;

// Build & release artifacts
inline constexpr const char* ModuleAssetName = "Module.dll";
inline constexpr const wchar_t* ModuleFileNameW = L"Module.dll";
inline constexpr const char* DecompilerAssetName = "decompiler.exe";
inline constexpr const wchar_t* DecompilerFileNameW = L"decompiler.exe";
inline constexpr const char* ChecksumsAssetName = "SHA256SUMS.txt";

// Auto-update configuration
inline const char* RepoSlug = XORSTR_STATIC("vercel-byte/IndiciaAutoupd");
inline const char* AutoUpdateUrl = XORSTR_STATIC("https://api.github.com/repos/vercel-byte/IndiciaAutoupd/releases/latest");
inline const char* UpdaterUserAgent = XORSTR_STATIC("Indicia-Updater");

// HTTP identity headers
inline const char* ExecutorUserAgent = XORSTR_STATIC("Indicia/1.0");
inline const char* FingerprintHeader = XORSTR_STATIC("Indicia-Fingerprint");
inline const char* UserIdentifierHeader = XORSTR_STATIC("Indicia-User-Identifier");

// Local services & endpoints
inline constexpr const char* CommHost = "127.0.0.1";
inline constexpr const char* CommPort = "6969";
inline constexpr const char* DecompilerUrl = "http://127.0.0.1:3000/decompile/raw";
inline constexpr const char* DecompilerProbeUrl = "http://127.0.0.1:3000/";

// Environment & paths
inline const char* HiddenGuiName = XORSTR_STATIC("IndiciaHiddenGui");
inline constexpr const char* WorkspaceSubdir = "workspace";
} // namespace ModuleInfo
