// Separate executable. Fixtures and screenshot capture never ship in the app.
#include "../main.cpp"
#include "../PwfClient.cpp"
#include <iostream>
#include <objidl.h>
using std::min;
using std::max;
#include <gdiplus.h>
#pragma comment(lib,"gdiplus.lib")
#pragma comment(lib,"ole32.lib")

using namespace desktop;
static int checks = 0;
#define CHECK(test) do { if (!(test)) throw std::runtime_error(#test); ++checks; } while (false)

template<class Error, class Fn>
static bool Refuses(Fn fn)
{
    try { fn(); }
    catch (const Error&) { return true; }
    return false;
}

static void Capture(Window& w,const wchar_t* name)
{
    const int width = w.Px(w.Width), height = w.Px(w.Height);
    auto screen = GetDC(nullptr);
    auto dc = CreateCompatibleDC(screen);
    auto bitmap = CreateCompatibleBitmap(screen,width,height);
    auto old = SelectObject(dc,bitmap);
    w.Paint(dc);
    for (auto c : w.controls)
    {
        if (!(GetWindowLongW(c,GWL_STYLE) & WS_VISIBLE)) continue;
        RECT rect{};
        GetWindowRect(c,&rect);
        MapWindowPoints(nullptr,w.hwnd,reinterpret_cast<LPPOINT>(&rect),2);
        int state = SaveDC(dc);
        IntersectClipRect(dc,rect.left,rect.top,rect.right,rect.bottom);
        SetViewportOrgEx(dc,rect.left,rect.top,nullptr);
        SendMessageW(c,WM_PRINT,reinterpret_cast<WPARAM>(dc),PRF_CLIENT|PRF_NONCLIENT|PRF_ERASEBKGND);
        RestoreDC(dc,state);
    }
    SelectObject(dc,old);
    CLSID png{};
    CLSIDFromString(L"{557cf406-1a04-11d3-9a73-0000f81ef32e}",&png);
    {
        Gdiplus::Bitmap image(bitmap,nullptr);
        CHECK(image.Save(name,&png) == Gdiplus::Ok);
    }
    DeleteObject(bitmap);
    DeleteDC(dc);
    ReleaseDC(nullptr,screen);
}

static void Tests(bool pictures)
{
    CHECK(PwfClient::ProtocolSelfTest());
    CHECK(!VerifyServerSignature("test","YWJj"));
    CHECK(PwfClient::EndsSession("CLIENT_TOO_OLD"));
    CHECK(PwfClient::EndsSession("SESSION_REVOKED"));
    CHECK(!PwfClient::EndsSession("RATE_LIMITED"));
    CHECK(!PwfResponse::Parse(R"({"success":"true"})").Success());
    CHECK(Refuses<std::invalid_argument>([]{ PwfClient api(std::string(64,'a'),"https://example.invalid"); }));
    PwfClient api(std::string(64,'a'));
    CHECK(!api.IsSignedIn() && api.Addons().empty() && api.SupportId().empty());
    CHECK(Refuses<std::logic_error>([&]{ api.GetAddons(); }));
    CHECK(Refuses<std::logic_error>([&]{ api.RedeemAddon("unused"); }));
    CHECK(Refuses<std::logic_error>([&]{ api.GetVariable("name"); }));
    CHECK(Refuses<std::logic_error>([&]{ api.ListVariables(); }));
    CHECK(Refuses<std::logic_error>([&]{ api.SetVariable("name","value"); }));
    CHECK(Refuses<std::logic_error>([&]{ api.DeleteVariable("name"); }));
    CHECK(Refuses<std::runtime_error>([&]{ api.GetResource("manual"); }));
    CHECK(Refuses<std::runtime_error>([&]{ api.ListResources(); }));
    CHECK(Refuses<std::invalid_argument>([&]{ api.CheckUpdate(""); }));
    CHECK(Refuses<std::invalid_argument>([&]{ api.AccountLogin("user",""); }));
    Json resource = {{"data","YWJj"},{"sha256","ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}};
    CHECK(VerifiedResourceBytes(resource) == ByteVector({'a','b','c'}));
    resource["sha256"] = "";
    CHECK(Refuses<PwfSecurityError>([&]{ VerifiedResourceBytes(resource); }));
    CHECK(ValidSecret(Text(64,L'a')) && !ValidSecret(Text(64,L'z')) && !ValidSecret(Text(63,L'a')));
    CHECK(Wide(Utf8(L"العربية 中文 Türkçe")) == L"العربية 中文 Türkçe");
    CHECK(ExpiryUtc(L"2026-01-01T00:00:00Z") == 1767225600);
    CHECK(ExpiryUtc(L"2026-02-31 00:00:00") == 0);
    CHECK(TimeLeft(3660,0) == L"1h 1m" && TimeLeft(10,11) == L"Expired");
    CHECK(TimeLeft(90000,0) == L"1d 1h" && TimeLeft(1,0) == L"Under a minute");

    auto data = Json::parse(R"({"success":true,"session_id":"private-session","app":{"name":"Pixel Forge"},
        "user":{"key_type":"Lifetime","expires_at":null,"support_id":"01234567","license_key":"private-key","hwid":"private-device"}})");
    auto s = Overview(data,false,30);
    CHECK(s.support == L"01234567" && s.remaining == L"Lifetime");
    CHECK(Diagnostic(s).find(L"private") == Text::npos && Diagnostic(s).find(s.support) == Text::npos);
    data["user"]["support_id"] = "1234567X";
    data["user"].erase("expires_at");
    auto account = Overview(data,true,15);
    CHECK(account.support.empty() && account.remaining == L"Unavailable" && account.account);
    CHECK(Reason("CLIENT_TOO_OLD").find(L"Update required") == 0);
    CHECK(Reason("private-value").find(L"private-value") == Text::npos);

    Window w;
    w.Create();
    auto masked = [&](Id id) { return (GetWindowLongW(w.Control(id),GWL_STYLE) & ES_PASSWORD) != 0; };
    CHECK(masked(Key) && masked(Secret) && Read(w.Control(Secret)).empty());
    CHECK(!(GetWindowLongW(w.Control(Move),GWL_STYLE) & WS_VISIBLE));
    if (pictures) Capture(w,L"docs/login.png");
    w.Command(Login);
    CHECK(w.failed && !w.busy && !w.client);
    Result denied;
    denied.reply = PwfResponse::Parse(R"({"success":false,"error_code":"HWID_MISMATCH","message":"private-key"})");
    w.Finish(denied);
    CHECK((GetWindowLongW(w.Control(Move),GWL_STYLE) & WS_VISIBLE) && w.message.find(L"private") == Text::npos);
    if (pictures) Capture(w,L"docs/move-license.png");
    SetWindowTextW(w.Control(Key),L"changed");
    CHECK(!(GetWindowLongW(w.Control(Move),GWL_STYLE) & WS_VISIBLE));
    SendMessageW(w.Control(AccountTab),BM_CLICK,0,0);
    CHECK(w.page == AccountTab && masked(Password) && !w.Control(Key));
    w.Command(RegisterTab);
    CHECK(masked(Spare) && masked(Password) && w.Control(Email));
    w.summary = s;
    w.Show(Home);
    CHECK(IsWindowEnabled(w.Control(CopyId)) && !w.Control(Account) && !w.Control(Secret));
    for (auto& l : w.labels) CHECK(l.text.find(L"private-") == Text::npos);
    if (pictures) Capture(w,L"docs/dashboard.png");
    w.summary = account;
    w.Show(Home);
    CHECK(!IsWindowEnabled(w.Control(CopyId)) && w.Control(Account));
    w.Show(Account);
    CHECK(masked(NewPass) && masked(OldPass));
    w.Show(Extras);
    CHECK(masked(AddKey));
    w.Show(Files);
    CHECK(w.Control(Download) && w.Control(FileList));
    w.Show(Vars);
    w.Populate({L"theme",L"language"});
    SendMessageW(w.Control(Items),LB_SETCURSEL,1,0);
    w.SelectItem();
    CHECK(Read(w.Control(VarName)) == L"language");
    w.Show(Diagnostics);
    CHECK(w.Control(CopyInfo) && !w.Control(VarValue));
    w.Tick();
    CHECK(w.page == KeyTab && w.summary.support.empty() && !w.Control(CopyInfo));
    DestroyWindow(w.hwnd);
}

int main(int argc,char** argv)
{
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_SYSTEM_AWARE);
    Gdiplus::GdiplusStartupInput input;
    ULONG_PTR token{};
    Gdiplus::GdiplusStartup(&token,&input,nullptr);
    int status = 0;
    try
    {
        Tests(argc == 2 && std::string(argv[1]) == "--screenshots");
        std::cout << checks << " checks passed\n";
    }
    catch (const std::exception& e)
    {
        std::cerr << "Failed after " << checks << " checks: " << e.what() << "\n";
        status = 1;
    }
    Gdiplus::GdiplusShutdown(token);
    return status;
}
