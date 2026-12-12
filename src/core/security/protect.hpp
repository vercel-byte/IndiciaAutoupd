#pragma once

// Indicia protection layer.
//
// The real lock is asymmetric: the SERVER holds an ECDSA P-256 private key and
// signs an auth token; this module bakes only the PUBLIC key, so a leaked binary
// cannot forge a token. The token is HWID-bound and expiring, so it is useless
// on another machine and must be refreshed against the live server. Script
// execution is gated on a valid token. Anti-debug raises the cost on top.
//
// Enforcement is OFF by default (kEnforce) so the module keeps working until the
// server issues real tokens. Flip kEnforce to true (and bake the real public key
// + ship the server edge function + app token writer) to activate.
//
// HWID formula (the app, server and emulator MUST match it byte-for-byte):
//   sha256( MachineGuid "|" <C: volume serial, decimal> "|" <ComputerName>
//           "|indicia-hwid-v1" )
//
// Token file: %LOCALAPPDATA%\Indicia\auth.token  (base64 of 124 bytes)
//   payload(60) = magic "IND1"(4) | hwid(32) | expiry_unix_i64_LE(8) | nonce(16)
//   signature(64) = ECDSA P-256 (r||s) over sha256(payload)

#include "core/roblox/security/xorstr.hpp"

#include <windows.h>

#include <bcrypt.h>
#include <tlhelp32.h>

#include <array>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#pragma comment(lib, "bcrypt.lib")

namespace indicia::security
{
// ---- flags -----------------------------------------------------------------
// Turn these on once the server side is live (ideally via a build define).
inline std::atomic<bool> kEnforce{false};        // block execution without a valid token
inline std::atomic<bool> kAntiDebugBlock{false}; // treat a detected debugger as invalid
inline std::atomic<bool> kTamperBlock{false};    // treat detected code tampering as invalid

inline std::atomic<bool> g_session_ok{false};
inline std::atomic<bool> g_debugger_seen{false};
inline std::atomic<bool> g_tampered{false};

// ---- baked server public key -----------------------------------------------
// ECDSA P-256 public key as raw X(32) || Y(32). The matching private key lives
// only as a Supabase secret (INDICIA_SIGN_JWK) used by the issue-token function.
inline constexpr unsigned char kPubKey[64] = {
    0x18, 0x83, 0x23, 0x67, 0x6c, 0x82, 0x37, 0x15, 0x00, 0x5f, 0x5a, 0xb8, 0xef, 0x1b, 0xce, 0x64,
    0x12, 0x40, 0x35, 0x0f, 0xd4, 0x4f, 0x04, 0x9e, 0x18, 0x25, 0x65, 0x5f, 0x50, 0xf2, 0x6e, 0x7f,
    0x11, 0x5d, 0xa3, 0xb0, 0xe4, 0x04, 0x12, 0x31, 0x72, 0x61, 0x7c, 0x1a, 0x49, 0x27, 0x32, 0x1d,
    0xe2, 0x89, 0xd9, 0xb9, 0x17, 0xae, 0xc3, 0xc1, 0xd5, 0x1d, 0xe5, 0x98, 0xf8, 0x41, 0x0d, 0x43};

// ---- primitives ------------------------------------------------------------
inline std::array<uint8_t, 32> sha256(const void* data, size_t len)
{
    std::array<uint8_t, 32> out{};
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE h = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0)
    {
        if (BCryptCreateHash(alg, &h, nullptr, 0, nullptr, 0, 0) == 0)
        {
            BCryptHashData(h, reinterpret_cast<PUCHAR>(const_cast<void*>(data)), static_cast<ULONG>(len), 0);
            BCryptFinishHash(h, out.data(), 32, 0);
            BCryptDestroyHash(h);
        }
        BCryptCloseAlgorithmProvider(alg, 0);
    }
    return out;
}

inline bool ecdsa_p256_verify(const uint8_t pub[64], const uint8_t* hash, size_t hash_len, const uint8_t sig[64])
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0) != 0)
        return false;

    std::vector<uint8_t> blob(sizeof(BCRYPT_ECCKEY_BLOB) + 64);
    auto* hdr = reinterpret_cast<BCRYPT_ECCKEY_BLOB*>(blob.data());
    hdr->dwMagic = BCRYPT_ECDSA_PUBLIC_P256_MAGIC;
    hdr->cbKey = 32;
    std::memcpy(blob.data() + sizeof(BCRYPT_ECCKEY_BLOB), pub, 64);

    BCRYPT_KEY_HANDLE key = nullptr;
    bool ok = false;
    if (BCryptImportKeyPair(alg, nullptr, BCRYPT_ECCPUBLIC_BLOB, &key, blob.data(), static_cast<ULONG>(blob.size()),
                            0) == 0)
    {
        ok = BCryptVerifySignature(key, nullptr, reinterpret_cast<PUCHAR>(const_cast<uint8_t*>(hash)),
                                   static_cast<ULONG>(hash_len), reinterpret_cast<PUCHAR>(const_cast<uint8_t*>(sig)),
                                   64, 0) == 0;
        BCryptDestroyKey(key);
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

inline std::vector<uint8_t> b64_decode(const std::string& in)
{
    auto val = [](char c) -> int
    {
        if (c >= 'A' && c <= 'Z')
            return c - 'A';
        if (c >= 'a' && c <= 'z')
            return c - 'a' + 26;
        if (c >= '0' && c <= '9')
            return c - '0' + 52;
        if (c == '+')
            return 62;
        if (c == '/')
            return 63;
        return -1;
    };
    std::vector<uint8_t> out;
    int buf = 0, bits = 0;
    for (char c : in)
    {
        if (c == '=' || c == '\n' || c == '\r' || c == ' ')
            continue;
        int v = val(c);
        if (v < 0)
            continue;
        buf = (buf << 6) | v;
        bits += 6;
        if (bits >= 8)
        {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((buf >> bits) & 0xFF));
        }
    }
    return out;
}

// ---- HWID ------------------------------------------------------------------
inline std::array<uint8_t, 32> hwid_raw()
{
    std::string s;
    {
        HKEY k = nullptr;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, XORSTR("SOFTWARE\\Microsoft\\Cryptography"), 0,
                          KEY_READ | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS)
        {
            char b[128] = {};
            DWORD sz = sizeof(b), type = 0;
            if (RegQueryValueExA(k, XORSTR("MachineGuid"), nullptr, &type, reinterpret_cast<LPBYTE>(b), &sz) ==
                    ERROR_SUCCESS &&
                type == REG_SZ)
                s.append(b, sz ? sz - 1 : 0);
            RegCloseKey(k);
        }
    }
    {
        DWORD serial = 0;
        GetVolumeInformationA(XORSTR("C:\\"), nullptr, 0, &serial, nullptr, nullptr, nullptr, 0);
        s += "|";
        s += std::to_string(serial);
    }
    {
        char n[256] = {};
        DWORD nl = sizeof(n);
        if (GetComputerNameA(n, &nl))
        {
            s += "|";
            s.append(n, nl);
        }
    }
    s += XORSTR("|indicia-hwid-v1");
    return sha256(s.data(), s.size());
}

// ---- anti-debug ------------------------------------------------------------
inline bool debugger_present()
{
    if (IsDebuggerPresent())
        return true;
    BOOL remote = FALSE;
    if (CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote) && remote)
        return true;
#ifdef _M_X64
    // PEB.BeingDebugged (gs:[0x60] -> PEB, +0x02)
    if (*reinterpret_cast<const BYTE*>(__readgsqword(0x60) + 2))
        return true;
#endif
    // Hardware breakpoints in debug registers.
    CONTEXT ctx{};
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (GetThreadContext(GetCurrentThread(), &ctx) && (ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3))
        return true;
    return false;
}

inline bool cracking_tool_running()
{
    // Names kept XOR-encrypted in the image; decrypted transiently into locals.
    const std::string bad[] = {XORSTR("x64dbg.exe"),         XORSTR("x32dbg.exe"),   XORSTR("ollydbg.exe"),
                               XORSTR("ida.exe"),            XORSTR("ida64.exe"),    XORSTR("idaq.exe"),
                               XORSTR("idaq64.exe"),         XORSTR("cheatengine-x86_64.exe"),
                               XORSTR("cheatengine.exe"),    XORSTR("dnspy.exe"),    XORSTR("httpdebugger.exe"),
                               XORSTR("fiddler.exe"),        XORSTR("wireshark.exe"), XORSTR("ghidra.exe"),
                               XORSTR("scylla_x64.exe"),     XORSTR("reclass.exe")};
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE)
        return false;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    bool found = false;
    if (Process32FirstW(snap, &pe))
    {
        do
        {
            char name[MAX_PATH] = {};
            WideCharToMultiByte(CP_ACP, 0, pe.szExeFile, -1, name, sizeof(name), nullptr, nullptr);
            for (const std::string& b : bad)
            {
                if (_stricmp(name, b.c_str()) == 0)
                {
                    found = true;
                    break;
                }
            }
        } while (!found && Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return found;
}

// ---- anti-tamper (self-integrity) ------------------------------------------
} // namespace indicia::security
extern "C" IMAGE_DOS_HEADER __ImageBase; // linker-provided base of this module
namespace indicia::security
{
// Locate this module's own .text section in memory (post-relocation).
inline bool own_text(const uint8_t*& out, size_t& size)
{
    auto* base = reinterpret_cast<uint8_t*>(&__ImageBase);
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        return false;
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE)
        return false;
    auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec)
    {
        if (std::memcmp(sec->Name, ".text", 5) == 0)
        {
            out = base + sec->VirtualAddress;
            size = sec->Misc.VirtualSize;
            return true;
        }
    }
    return false;
}

// Hash of our own code region; a runtime patch/hook changes it.
inline std::array<uint8_t, 32> text_hash()
{
    const uint8_t* t = nullptr;
    size_t n = 0;
    if (!own_text(t, n) || n == 0)
        return {};
    return sha256(t, n);
}

// SHA-256 of our own DLL file on disk, as hex — for server-side binary attestation
// (the server only issues a token when this matches the real release hash).
inline std::string self_file_hash_hex()
{
    HMODULE self = nullptr;
    wchar_t path[MAX_PATH] = {};
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            reinterpret_cast<LPCWSTR>(&__ImageBase), &self) ||
        GetModuleFileNameW(self, path, MAX_PATH) == 0)
        return {};
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE)
        return {};
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE h = nullptr;
    std::string hex;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0)
    {
        if (BCryptCreateHash(alg, &h, nullptr, 0, nullptr, 0, 0) == 0)
        {
            unsigned char buf[65536];
            DWORD got = 0;
            while (ReadFile(f, buf, sizeof(buf), &got, nullptr) && got)
                BCryptHashData(h, buf, got, 0);
            unsigned char digest[32] = {};
            if (BCryptFinishHash(h, digest, 32, 0) == 0)
            {
                static const char* k = "0123456789abcdef";
                for (unsigned char b : digest)
                {
                    hex.push_back(k[(b >> 4) & 0xF]);
                    hex.push_back(k[b & 0xF]);
                }
            }
            BCryptDestroyHash(h);
        }
        BCryptCloseAlgorithmProvider(alg, 0);
    }
    CloseHandle(f);
    return hex;
}

inline std::array<uint8_t, 32>& text_baseline()
{
    static std::array<uint8_t, 32> baseline{};
    return baseline;
}
inline std::atomic<bool>& have_baseline()
{
    static std::atomic<bool> b{false};
    return b;
}

// ---- token verification ----------------------------------------------------
inline std::string token_path()
{
    char la[MAX_PATH] = {};
    if (GetEnvironmentVariableA(XORSTR("LOCALAPPDATA"), la, MAX_PATH) == 0 || la[0] == '\0')
        return {};
    return std::string(la) + XORSTR("\\Indicia\\auth.token");
}

inline std::string read_file(const std::string& path)
{
    HANDLE f = CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE)
        return {};
    std::string out;
    char buf[1024];
    DWORD got = 0;
    while (ReadFile(f, buf, sizeof(buf), &got, nullptr) && got)
        out.append(buf, got);
    CloseHandle(f);
    return out;
}

inline bool verify_token()
{
    const std::vector<uint8_t> raw = b64_decode(read_file(token_path()));
    if (raw.size() != 124)
        return false;
    const uint8_t* payload = raw.data();
    const uint8_t* sig = raw.data() + 60;
    if (std::memcmp(payload, XORSTR("IND1"), 4) != 0)
        return false;

    const auto digest = sha256(payload, 60);
    if (!ecdsa_p256_verify(kPubKey, digest.data(), digest.size(), sig))
        return false;

    const auto hw = hwid_raw();
    if (std::memcmp(payload + 4, hw.data(), 32) != 0)
        return false;

    int64_t expiry = 0;
    std::memcpy(&expiry, payload + 36, 8);
    if (expiry <= static_cast<int64_t>(::time(nullptr)))
        return false;

    return true;
}

// ---- public API ------------------------------------------------------------
// True when scripts may run: always when enforcement is off, otherwise only
// with a currently-valid server token (and no debugger when blocking is on).
inline bool execution_allowed()
{
    return !kEnforce.load(std::memory_order_relaxed) || g_session_ok.load(std::memory_order_relaxed);
}

inline void refresh()
{
    bool ok = verify_token();

    const bool dbg = debugger_present() || cracking_tool_running();
    g_debugger_seen.store(dbg, std::memory_order_relaxed);
    if (dbg && kAntiDebugBlock.load(std::memory_order_relaxed))
        ok = false;

    // Self-integrity: baseline our code once (early), then flag any later change.
    const auto cur = text_hash();
    if (!have_baseline().load(std::memory_order_acquire))
    {
        text_baseline() = cur;
        have_baseline().store(true, std::memory_order_release);
    }
    else if (cur != text_baseline())
    {
        g_tampered.store(true, std::memory_order_relaxed);
    }
    if (g_tampered.load(std::memory_order_relaxed) && kTamperBlock.load(std::memory_order_relaxed))
        ok = false;

    g_session_ok.store(ok, std::memory_order_relaxed);
}

inline void start()
{
    static std::once_flag once;
    std::call_once(once,
                   []()
                   {
                       // Capture the code baseline immediately, before anything can patch it.
                       text_baseline() = text_hash();
                       have_baseline().store(true, std::memory_order_release);
                       std::thread(
                           []()
                           {
                               for (;;)
                               {
                                   refresh();
                                   std::this_thread::sleep_for(std::chrono::seconds(8));
                               }
                           })
                           .detach();
                   });
}
} // namespace indicia::security
