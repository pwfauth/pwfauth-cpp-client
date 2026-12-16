#pragma once

#include <windows.h>
#include <commdlg.h>
#include <shellapi.h>
#include <dwmapi.h>
#include <algorithm>
#include <chrono>
#include <future>
#include <cstring>
#include <iomanip>
#include <sstream>
#include "PwfClient.h"

#pragma comment(lib, "comdlg32.lib")
#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "shell32.lib")

namespace desktop
{
using Text = std::wstring;
using Json = nlohmann::json;
inline constexpr char Version[] = "1.8.0";

inline Text Wide(const std::string& value)
{
    if (value.empty()) return {};
    const int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.c_str(), -1, nullptr, 0);
    if (!size) throw std::invalid_argument("Invalid UTF-8.");
    Text result(size, 0);
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.c_str(), -1, result.data(), size);
    result.pop_back();
    return result;
}

inline std::string Utf8(const Text& value)
{
    if (value.empty()) return {};
    const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.c_str(), -1, nullptr, 0, nullptr, nullptr);
    if (!size) throw std::invalid_argument("Invalid UTF-16.");
    std::string result(size, 0);
    WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.c_str(), -1, result.data(), size, nullptr, nullptr);
    result.pop_back();
    return result;
}

inline Text Field(const Json& obj, const char* name, const Text& fallback = {})
{
    const auto i = obj.find(name);
    return i != obj.end() && i->is_string() ? Wide(i->get<std::string>()) : fallback;
}

inline const Json& Child(const Json& obj, const char* name)
{
    static const Json empty = Json::object();
    const auto i = obj.find(name);
    return i != obj.end() && i->is_object() ? *i : empty;
}

inline bool Flag(const Json& obj, const char* name)
{
    const auto i = obj.find(name);
    return i != obj.end() && i->is_boolean() && i->get<bool>();
}

inline bool ValidSecret(const Text& value)
{
    return value.size() == 64 && value.find_first_not_of(L"0123456789ABCDEFabcdef") == Text::npos;
}

// The dashboard receives only the fields it draws. Never retain a copy of the login response.
struct Summary
{
    Text app, plan, expiry, remaining, support;
    int seconds = 0;
    std::int64_t end = 0;
    bool account = false;
};

inline std::int64_t NowSeconds()
{
    using namespace std::chrono;
    return duration_cast<seconds>(system_clock::now().time_since_epoch()).count();
}

inline std::int64_t ExpiryUtc(Text stamp)
{
    if (stamp.size() == 20 && stamp.back() == L'Z') stamp.pop_back();
    if (stamp.size() != 19) return 0;
    if (stamp[10] == L'T') stamp[10] = L' ';
    std::tm time{};
    std::wistringstream input(stamp);
    input.imbue(std::locale::classic());
    if (!(input >> std::get_time(&time,L"%Y-%m-%d %H:%M:%S"))) return 0;
    SYSTEMTIME st{};
    st.wYear = static_cast<WORD>(time.tm_year+1900);
    st.wMonth = static_cast<WORD>(time.tm_mon+1);
    st.wDay = static_cast<WORD>(time.tm_mday);
    st.wHour = static_cast<WORD>(time.tm_hour);
    st.wMinute = static_cast<WORD>(time.tm_min);
    st.wSecond = static_cast<WORD>(time.tm_sec);
    FILETIME ft{};
    if (!SystemTimeToFileTime(&st,&ft)) return 0;
    ULARGE_INTEGER ticks{};
    ticks.LowPart = ft.dwLowDateTime;
    ticks.HighPart = ft.dwHighDateTime;
    return static_cast<std::int64_t>(ticks.QuadPart/10000000) - 11644473600LL;
}

inline Text TimeLeft(std::int64_t end,std::int64_t now)
{
    if (now >= end) return L"Expired";
    auto minutes = (end-now)/60;
    if (!minutes) return L"Under a minute";
    if (minutes < 60) return std::to_wstring(minutes) + L" min";
    if (minutes < 1440) return std::to_wstring(minutes/60) + L"h " + std::to_wstring(minutes%60) + L"m";
    return std::to_wstring(minutes/1440) + L"d " + std::to_wstring(minutes/60%24) + L"h";
}

inline Summary Overview(const Json& reply, bool account, int seconds)
{
    const auto& user = Child(reply, "user");
    Summary view;
    view.account = account;
    view.seconds = seconds;
    view.app = Field(Child(reply, "app"), "name", L"My application");
    view.plan = account ? L"Customer account" : Field(user, "key_type", L"License key");
    auto duration = user.find("duration");
    if (!account && duration != user.end() && duration->is_number_integer() && *duration > 0 &&
        (view.plan == L"days" || view.plan == L"hours" || view.plan == L"months" || view.plan == L"years"))
        view.plan = Wide(duration->dump()) + L" " + view.plan;
    view.support = Field(user, "support_id");
    if (view.support.size() != 8 || view.support.find_first_not_of(L"0123456789") != Text::npos)
        view.support.clear();
    auto expiry = user.find("expires_at");
    if (expiry != user.end() && expiry->is_null())
    {
        view.expiry = L"Never expires";
        view.remaining = L"Lifetime";
    }
    else
    {
        auto stamp = Field(user,"expires_at");
        view.end = ExpiryUtc(stamp);
        view.expiry = stamp.empty() ? L"Unavailable" : stamp.substr(0, 16);
        std::replace(view.expiry.begin(), view.expiry.end(), L'T', L' ');
        auto days = user.find("days_remaining");
        view.remaining = view.end ? TimeLeft(view.end,NowSeconds()) :
            days != user.end() && days->is_number_integer() && *days >= 0 ?
            Wide(days->dump()) + (*days == 1 ? L" day" : L" days") : L"Unavailable";
    }
    return view;
}

inline Text Reason(const std::string& code)
{
    if (code == "CLIENT_TOO_OLD") return L"Update required. Install the latest version before signing in.";
    if (code == "CLOCK_SKEW") return L"Check the date and time on your PC, then sign in again.";
    if (code == "NETWORK_LOST") return L"Connection lost. Check your network and sign in again.";
    if (code == "HWID_MISMATCH" || code == "DEVICE_LIMIT") return L"Device limit reached. Review your devices or move the license.";
    if (code == "SELF_RESET_DISABLED") return L"Self-service moves are off. Contact support through the customer portal.";
    if (code == "RATE_LIMITED" || code == "RESET_COOLDOWN") return L"Please wait before retrying. Device moves may have a cooldown.";
    if (code == "KEY_REDEEMED") return L"This key was redeemed. Sign in with your account.";
    if (code == "INVALID_KEY" || code == "KEY_NOT_FOUND") return L"Check the license key and try again.";
    if (code == "INVALID_CREDENTIALS") return L"Check your username and password.";
    if (code == "USERNAME_EXISTS") return L"That username is taken. Choose a different one.";
    if (code == "KEY_REQUIRED") return L"Enter an unused license key to register for this app.";
    if (code == "REGISTRATION_DISABLED") return L"Registration is disabled for this app.";
    if (code == "MAINTENANCE") return L"The app is under maintenance.";
    if (code == "BANNED" || code == "KEY_BANNED" || code == "ACCOUNT_BANNED") return L"Access blocked. Contact support.";
    if (code == "PAUSED" || code == "KEY_PAUSED") return L"Your access is paused.";
    if (code == "EXPIRED" || code == "KEY_EXPIRED" || code == "ACCOUNT_EXPIRED") return L"Your access has expired.";
    if (code.rfind("TRIAL_", 0) == 0) return L"A trial is unavailable for this app or device.";
    if (code.rfind("ADDON_", 0) == 0) return L"Check the add-on key and make sure it is unused.";
    if (code == "NOT_FOUND") return L"Check the file name and your access to it.";
    if (PwfClient::EndsSession(code)) return L"The session ended. Sign in again.";
    return L"Request declined. Check your details or contact the developer.";
}

inline Text Failure()
{
    try { throw; }
    catch (const PwfSecurityError&) { return L"Reply or file verification failed. Operation stopped."; }
    catch (const PwfHardwareIdError&) { return L"No stable device ID is available on this PC."; }
    catch (const PwfNetworkError&) { return L"Cannot reach PWF Auth. Check your connection."; }
    catch (const PwfHttpError& e) { return e.Status() == 401 ? L"Check your app secret." : L"The service is unavailable. Try again later."; }
    catch (const std::invalid_argument&) { return L"Check the fields and try again."; }
    catch (...) { return L"The request could not be completed. Check your settings."; }
}

inline Text Diagnostic(const Summary& s)
{
    return L"PWF Auth C++ " + Wide(Version) + L"\r\nSign-in: " + (s.account ? L"Account" : L"License key") +
        L"\r\nHeartbeat: " + std::to_wstring(s.seconds) + L"s\r\nReply verification: V2";
}

inline Text Trim(Text value)
{
    auto start = value.find_first_not_of(L" \t\r\n");
    return start == Text::npos ? L"" : value.substr(start, value.find_last_not_of(L" \t\r\n") - start + 1);
}

inline Text Read(HWND edit)
{
    if (!edit) return {};
    Text text(GetWindowTextLengthW(edit) + 1, 0);
    text.resize(GetWindowTextW(edit, text.data(), static_cast<int>(text.size())));
    return text;
}

inline bool Copy(HWND window, const Text& text)
{
    if (text.empty() || !OpenClipboard(window)) return false;
    const auto size = (text.size() + 1) * sizeof(wchar_t);
    auto memory = GlobalAlloc(GMEM_MOVEABLE, size);
    bool ok = false;
    if (memory)
    {
        if (auto* ptr = GlobalLock(memory))
        {
            std::memcpy(ptr, text.c_str(), size);
            GlobalUnlock(memory);
            ok = EmptyClipboard() && SetClipboardData(CF_UNICODETEXT, memory);
        }
        if (!ok) GlobalFree(memory);
    }
    CloseClipboard();
    return ok;
}
}
