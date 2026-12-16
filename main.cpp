#include "Desktop.h"

namespace desktop
{
constexpr COLORREF Bg = RGB(10,10,10), Surface = RGB(19,19,19), Entry = RGB(34,34,34),
    Border = RGB(48,48,48), Ink = RGB(237,237,237), Muted = RGB(169,169,169),
    Mint = RGB(60,207,145), Alert = RGB(255,154,154);

enum Id
{
    Portal = 101, KeyTab, AccountTab, RegisterTab, Login, Register, Move, Trial,
    Home, Extras, Files, Vars, Account, Diagnostics, SignOut, CopyId, CopyInfo,
    Refresh, Unlock, FileList, Download, VarList, VarRead, VarWrite, VarDelete,
    ChangePass, Update, Secret, Key, Username, Password, Email, Spare, AddKey,
    FileName, VarName, VarValue, OldPass, NewPass, Items
};

struct EndSignal
{
    std::mutex guard;
    std::string code;
};

struct Result
{
    PwfResponse reply;
    Text error;
    std::vector<unsigned char> bytes;
    std::vector<std::string> files;
};

using Client = std::shared_ptr<PwfClient>;

struct Window
{
    static constexpr int Width = 948, Height = 622;
    HWND hwnd = nullptr;
    int dpi = 96;
    HFONT fonts[5]{};
    HBRUSH field = CreateSolidBrush(Entry);
    Id page = KeyTab, primary = Login, job = Login;
    bool busy = false, closing = false, modal = false, failed = false;
    Text message, secret, username;
    Summary summary;
    size_t remainingLabel = 0;
    ULONGLONG nextRefresh = 0;
    Client client;
    std::shared_ptr<EndSignal> ended;
    std::future<Result> pending;
    Json lastAddons;
    std::vector<HWND> controls;
    struct Label { Text text; RECT bounds; COLORREF color; int font; };
    struct Block { RECT bounds; COLORREF color; int radius; };
    std::vector<Label> labels;
    std::vector<Block> blocks;

    ~Window()
    {
        if (pending.valid()) pending.wait();
        if (client) client->StopHeartbeat();
        for (auto font : fonts) DeleteObject(font);
        DeleteObject(field);
    }

    int Px(int n) const { return MulDiv(n, dpi, 96); }
    RECT Area(int x, int y, int w, int h) const { return {Px(x),Px(y),Px(x+w),Px(y+h)}; }
    HWND Control(int id) const { return GetDlgItem(hwnd,id); }
    bool SignedPage() const { return page >= Home && page <= Diagnostics; }
    bool Active() const { return client && client->IsSignedIn(); }

    void Scale(int value)
    {
        dpi = value;
        const int sizes[] = {13,15,16,21,30};
        for (int i=0; i<5; ++i)
        {
            if (fonts[i]) DeleteObject(fonts[i]);
            fonts[i] = CreateFontW(-Px(sizes[i]),0,0,0,i>=2 ? FW_SEMIBOLD : FW_NORMAL,
                FALSE,FALSE,FALSE,DEFAULT_CHARSET,OUT_DEFAULT_PRECIS,CLIP_DEFAULT_PRECIS,
                CLEARTYPE_QUALITY,DEFAULT_PITCH,L"Segoe UI");
        }
    }

    void LabelAt(Text text,int x,int y,int w,int font=1,COLORREF color=Ink,int h=26)
    {
        labels.push_back({std::move(text),Area(x,y,w,h),color,font});
    }

    void Panel(int x,int y,int w,int h,COLORREF color=Surface,int radius=14)
    {
        blocks.push_back({Area(x,y,w,h),color,Px(radius)});
    }

    static void Fill(HDC dc,RECT r,COLORREF color,int corner)
    {
        auto brush = CreateSolidBrush(color);
        auto old = SelectObject(dc,brush);
        auto pen = SelectObject(dc,GetStockObject(NULL_PEN));
        RoundRect(dc,r.left,r.top,r.right+1,r.bottom+1,corner,corner);
        SelectObject(dc,pen);
        SelectObject(dc,old);
        DeleteObject(brush);
    }

    void Draw(HDC dc,const Text& text,RECT bounds,int font,COLORREF color,UINT align=DT_LEFT)
    {
        auto old = SelectObject(dc,fonts[font]);
        SetBkMode(dc,TRANSPARENT);
        SetTextColor(dc,color);
        DrawTextW(dc,text.c_str(),-1,&bounds,align|DT_SINGLELINE|DT_VCENTER|DT_END_ELLIPSIS|DT_NOPREFIX);
        SelectObject(dc,old);
    }

    void Paint(HDC dc)
    {
        Fill(dc,Area(0,0,Width,Height),Bg,0);
        for (auto& b : blocks) Fill(dc,b.bounds,b.color,b.radius);
        Fill(dc,Area(26,18,32,32),Ink,Px(32));
        Fill(dc,Area(37,25,10,10),Bg,Px(10));
        Fill(dc,Area(39,32,6,10),Bg,0);
        for (auto& l : labels) Draw(dc,l.text,l.bounds,l.font,l.color);
        Draw(dc,message,Area(26,575,895,43),1,failed ? Alert : Mint);
    }

    void DrawButton(const DRAWITEMSTRUCT& d)
    {
        const auto id = static_cast<Id>(d.CtlID);
        const bool nav = id >= Home && id <= Diagnostics;
        const bool selected = id == page;
        const bool accent = id == primary;
        auto fill = accent ? Ink : selected ? Border : nav ? Surface : Entry;
        if (d.itemState & ODS_SELECTED) fill = accent ? Muted : Border;
        Fill(d.hDC,d.rcItem,nav || id == CopyId || id == SignOut ? Surface : Bg,0);
        Fill(d.hDC,d.rcItem,fill,Px(14));
        auto r = d.rcItem;
        if (nav) r.left += Px(14);
        Draw(d.hDC,Read(d.hwndItem),r,1,(d.itemState & ODS_DISABLED) ? Muted :
            accent ? Bg : selected ? Mint : Ink,nav ? DT_LEFT : DT_CENTER);
        if ((d.itemState & ODS_FOCUS) && !(d.itemState & ODS_NOFOCUSRECT))
        {
            auto focus = d.rcItem;
            InflateRect(&focus,-Px(4),-Px(4));
            auto frame = CreateSolidBrush(accent ? Bg : Muted);
            FrameRect(d.hDC,&focus,frame);
            DeleteObject(frame);
        }
    }

    HWND Add(Id id,const wchar_t* type,const Text& text,DWORD style,int x,int y,int w,int h)
    {
        auto c = CreateWindowExW(0,type,text.c_str(),WS_CHILD|WS_VISIBLE|WS_TABSTOP|style,
            Px(x),Px(y),Px(w),Px(h),hwnd,reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),GetModuleHandleW(nullptr),nullptr);
        if (!c) throw std::runtime_error("Control creation failed.");
        controls.push_back(c);
        SendMessageW(c,WM_SETFONT,reinterpret_cast<WPARAM>(fonts[1]),TRUE);
        return c;
    }

    void Button(Id id,const Text& label,int x,int y,int w,int h=40)
    {
        Add(id,L"BUTTON",label,BS_OWNERDRAW,x,y,w,h);
    }

    void Input(Id id,const Text& label,int x,int y,int w,bool hidden=false,const Text& value={})
    {
        LabelAt(label,x,y,w,0,Muted,20);
        Panel(x,y+24,w,40,Entry,12);
        auto edit = Add(id,L"EDIT",value,ES_AUTOHSCROLL|(hidden ? ES_PASSWORD : 0),x+12,y+34,w-24,22);
        SendMessageW(edit,EM_SETLIMITTEXT,id == VarValue ? 4097 : 512,0);
        if (hidden) SendMessageW(edit,EM_SETPASSWORDCHAR,0x25cf,0);
    }

    void List(int height)
    {
        Add(Items,L"LISTBOX",L"",WS_VSCROLL|LBS_NOTIFY|LBS_NOINTEGRALHEIGHT|LBS_HASSTRINGS,262,175,635,height);
        SendMessageW(Control(Items),LB_SETITEMHEIGHT,0,Px(24));
    }

    void Notice(Text text,bool error=false)
    {
        message = std::move(text);
        failed = error;
        auto r = Area(0,575,Width,47);
        InvalidateRect(hwnd,&r,FALSE);
    }

    void Show(Id target)
    {
        for (auto item : controls) DestroyWindow(item);
        controls.clear();
        labels.clear();
        blocks.clear();
        message.clear();
        page = target;
        primary = Login;
        LabelAt(L"PWF Auth",67,14,107,3,Ink,39);
        LabelAt(L"/     C++ desktop",183,21,160,1,Muted);
        LabelAt(L"v1.8.0",695,21,65,0,Muted);
        Button(Portal,L"Customer portal  ↗",761,15,161,38);
        Panel(0,67,Width,1,Border,0);
        Panel(0,574,Width,1,Border,0);
        if (!SignedPage()) SignInLayout();
        else Workspace();
        InvalidateRect(hwnd,nullptr,FALSE);
    }

    void SignInLayout()
    {
        LabelAt(L"WINDOWS    /    C++ 17",60,152,330,0,Mint);
        LabelAt(page==RegisterTab ? L"Create an account" : L"Sign in to your app",58,188,375,4,Ink,48);
        LabelAt(L"Use a license key or a customer account",60,249,375,1,Muted);
        LabelAt(L"from the same PWF Auth application.",60,274,375,1,Muted);
        Panel(60,327,317,1,Border,0);
        LabelAt(L"Testing a new integration?",60,351,356,2);
        LabelAt(L"Find your app secret in App settings.",60,386,365,1,Muted);
        LabelAt(L"Use a test license to link this PC.",60,411,365,1,Muted);
        Panel(428,118,1,410,Border,0);
        const int x=488,w=396;
        if (page == RegisterTab)
        {
            primary = Register;
            Input(Secret,L"App secret",x,81,w,true,secret);
            Input(Username,L"Username",x,157,w,false,username);
            Input(Password,L"Password",x,233,w,true);
            Input(Email,L"Email  ·  optional",x,309,w);
            Input(Spare,L"Unused license key  ·  optional, consumed on registration",x,385,w,true);
            Button(AccountTab,L"Back",x,482,100);
            Button(Register,L"Create account",x+112,482,w-112);
        }
        else
        {
            Button(KeyTab,L"License key",x,131,195);
            Button(AccountTab,L"Account",x+201,131,195);
            Input(Secret,L"App secret",x,192,w,true,secret);
            if (page == KeyTab)
            {
                Input(Key,L"License key",x,272,w,true);
                Button(Login,L"Sign in",x,362,w);
                Button(Trial,L"Start a free trial",x,414,w);
                Button(Move,L"Move this license to this PC",x,469,w);
                ShowWindow(Control(Move),SW_HIDE);
            }
            else
            {
                Input(Username,L"Username",x,272,w,false,username);
                Input(Password,L"Password",x,352,w,true);
                Button(Login,L"Sign in",x,440,w);
                Button(RegisterTab,L"Create account",x,492,w);
            }
        }
        SetFocus(Control(secret.empty() ? Secret : page == KeyTab ? Key : Username));
    }

    void Workspace()
    {
        Panel(0,68,218,506,Surface,0);
        LabelAt(L"WORKSPACE",26,92,170,0,Muted);
        Button(Home,L"Overview",12,134,194);
        Button(Extras,L"Add-ons",12,181,194);
        Button(Files,L"Protected files",12,228,194);
        Button(Vars,L"User variables",12,275,194);
        Button(Diagnostics,L"Diagnostics",12,322,194);
        if (summary.account) Button(Account,L"Change password",12,369,194);
        Button(SignOut,L"Sign out",12,508,194);
        LabelAt(Read(Control(page)),261,94,452,4,Ink,48);
        LabelAt(L"●   Signed in",801,107,124,1,Mint);
        const int x=262,w=635;
        switch (page)
        {
        case Home:
            Panel(x,163,w,156);
            LabelAt(summary.app,282,181,553,3,Ink,32);
            LabelAt(L"Plan",282,239,177,0,Muted);
            LabelAt(L"Time left",477,239,164,0,Muted);
            LabelAt(L"Expires (UTC)",662,239,202,0,Muted);
            LabelAt(summary.plan,282,266,177,2);
            remainingLabel = labels.size();
            LabelAt(summary.remaining,477,266,164,2);
            LabelAt(summary.expiry,662,266,208,2);
            Panel(x,333,w,115);
            LabelAt(L"Support ID",282,345,200,0,Muted);
            LabelAt(summary.support.empty()?L"Unavailable":summary.support,282,372,205,3);
            LabelAt(L"Share this number with support. Keep your key and password private.",282,405,580,1,Muted);
            Button(CopyId,L"Copy ID",755,354,119);
            EnableWindow(Control(CopyId),!summary.support.empty());
            LabelAt(L"Heartbeat every " + std::to_wstring(summary.seconds) + L" seconds",x,490,347,1,Muted);
            Button(Update,L"Check for updates",708,484,189);
            break;
        case Extras:
            LabelAt(L"Your access updates with each heartbeat.",x,140,w,1,Muted);
            List(158);
            lastAddons = Json();
            UpdateList();
            Input(AddKey,L"Add-on key",x,352,w,true);
            Button(Refresh,L"Refresh",x,447,147);
            Button(Unlock,L"Redeem add-on",710,447,187);
            primary = Unlock;
            break;
        case Files:
            LabelAt(L"List available files or enter the name supplied by your developer.",x,140,w,1,Muted);
            List(156);
            Input(FileName,L"File name",x,349,w);
            Button(FileList,L"List files",x,444,147);
            Button(Download,L"Download…",715,444,182);
            LabelAt(L"Choose a new file path after verification. Files are never executed.",x,502,w,1,Muted);
            primary = Download;
            break;
        case Vars:
            LabelAt(L"Select a name and choose Read to view its value. Use test data only.",x,140,w,1,Muted);
            List(109);
            Input(VarName,L"Name  ·  up to 64 letters, numbers, dots, underscores or hyphens",x,299,w);
            Input(VarValue,L"Value  ·  up to 4 KiB",x,379,w);
            Button(VarList,L"List names",x,472,143);
            Button(VarRead,L"Read",x+157,472,136);
            Button(VarDelete,L"Delete",x+307,472,140);
            Button(VarWrite,L"Save",x+461,472,174);
            primary = VarRead;
            break;
        case Account:
            LabelAt(L"Changing your password signs this account out on every device.",x,154,w,1,Muted);
            Input(OldPass,L"Current password",x,212,454,true);
            Input(NewPass,L"New password",x,294,454,true);
            Button(ChangePass,L"Change password",x,398,210);
            primary = ChangePass;
            break;
        case Diagnostics:
            Panel(x,169,w,219);
            LabelAt(L"Session summary",x+20,186,490,2);
            LabelAt(L"Windows desktop client    /    1.8.0",x+20,229,547);
            LabelAt(summary.account ? L"Sign-in    /    Account" : L"Sign-in    /    License key",x+20,264,547);
            LabelAt(L"Heartbeat    /    " + std::to_wstring(summary.seconds) + L"s",x+20,299,547);
            LabelAt(L"Reply verification    /    V2",x+20,334,547);
            Button(CopyInfo,L"Copy summary",x,416,179);
            break;
        default: break;
        }
        SetFocus(Control(page));
    }

    void Populate(const std::vector<Text>& names)
    {
        auto list = Control(Items);
        SendMessageW(list,LB_RESETCONTENT,0,0);
        for (auto& name : names)
            SendMessageW(list,LB_ADDSTRING,0,reinterpret_cast<LPARAM>(name.c_str()));
    }

    void UpdateList()
    {
        if (page != Extras || !Active()) return;
        auto addons = client->Addons();
        if (addons == lastAddons) return;
        lastAddons = addons;
        std::vector<Text> rows;
        for (auto& item : addons)
        {
            auto name = Field(item,"name",Field(item,"code",L"Add-on"));
            auto expiry = Field(item,"expires_at");
            if (!expiry.empty()) name += L"   /   Expires " + expiry.substr(0,10);
            rows.push_back(name);
        }
        if (rows.empty()) rows.push_back(L"No active add-ons");
        Populate(rows);
    }

    void SelectItem()
    {
        if (page != Vars && page != Files) return;
        auto list = Control(Items);
        auto index = SendMessageW(list,LB_GETCURSEL,0,0);
        if (index == LB_ERR) return;
        auto len = SendMessageW(list,LB_GETTEXTLEN,index,0);
        if (len == LB_ERR) return;
        Text name(len+1,0);
        SendMessageW(list,LB_GETTEXT,index,reinterpret_cast<LPARAM>(name.data()));
        SetWindowTextW(Control(page == Vars ? VarName : FileName),name.c_str());
    }

    void Lock(bool value)
    {
        busy = value;
        for (auto c : controls)
            EnableWindow(c,!value && (c != Control(CopyId) || !summary.support.empty()));
    }

    bool Confirm(const wchar_t* text)
    {
        modal = true;
        auto result = MessageBoxW(hwnd,text,L"PWF Auth",MB_YESNO|MB_DEFBUTTON2|MB_ICONWARNING);
        modal = false;
        return result == IDYES && (!SignedPage() || Active());
    }

    void Command(Id id)
    {
        if (busy || modal || (closing && id != SignOut)) return;
        if (SignedPage() && !Active() && id != SignOut) return;
        if (id == Portal)
        {
            if (reinterpret_cast<INT_PTR>(ShellExecuteW(hwnd,L"open",L"https://pwfauth.com/customer",
                nullptr,nullptr,SW_SHOWNORMAL)) <= 32) Notice(L"Open https://pwfauth.com/customer in your browser.",true);
            return;
        }
        if (id >= KeyTab && id <= RegisterTab)
        {
            if (page == id) return;
            secret = Read(Control(Secret));
            if (Control(Username)) username = Read(Control(Username));
            return Show(id);
        }
        if (id >= Home && id <= Diagnostics)
        {
            if (page != id) Show(id);
            return;
        }
        if (id == CopyId || id == CopyInfo)
        {
            const bool ok = Copy(hwnd,id == CopyId ? summary.support : Diagnostic(summary));
            return Notice(ok ? L"Copied to clipboard." : L"Clipboard unavailable.",!ok);
        }
        if (!Control(id) && id != SignOut) return;
        auto input = [&](Id fieldId) { return Utf8(Trim(Read(Control(fieldId)))); };
        const auto key = input(Key), spare = input(Spare), email = input(Email), addon = input(AddKey);
        const auto password = Utf8(Read(Control(Password))), current = Utf8(Read(Control(OldPass)));
        const auto next = Utf8(Read(Control(NewPass))), name = input(VarName), file = input(FileName);
        const auto value = id == VarWrite ? Utf8(Read(Control(VarValue))) : std::string{};
        const bool account = page == AccountTab;
        if (!SignedPage() && id != SignOut)
        {
            secret = Trim(Read(Control(Secret)));
            if (!ValidSecret(secret)) return Notice(L"Enter your 64-character hexadecimal app secret.",true);
            if (page != KeyTab) username = Trim(Read(Control(Username)));
            if (page != KeyTab && (username.empty() || password.empty()))
                return Notice(L"Enter your username and password.",true);
            if (page == KeyTab && id != Trial && key.empty()) return Notice(L"Enter a license key.",true);
        }
        if (id == Move && (!IsWindowVisible(Control(Move)) ||
            !Confirm(L"This unlinks all devices and ends active sessions. A cooldown may apply. Move this license to this PC?"))) return;
        if (id == Trial && !Confirm(L"Start a trial for this device? This can use your one free trial.")) return;
        if (id == Register && !spare.empty() && !Confirm(L"Use this license to create the account? The key will no longer work on its own.")) return;
        if (id == ChangePass)
        {
            if (current.empty() || next.empty() || current == next) return Notice(L"Enter your current password and a different new password.",true);
            if (!Confirm(L"Change your password and sign out on all devices?")) return;
        }
        if (id == Unlock)
        {
            if (addon.empty()) return Notice(L"Enter an add-on key.",true);
            if (!Confirm(L"Redeem this add-on key now? You can only use it once.")) return;
        }
        if (id == Download && file.empty()) return Notice(L"Enter a file name or select a file.",true);
        if (id >= VarRead && id <= VarDelete && name.empty()) return Notice(L"Enter a variable name.",true);
        if (id == VarWrite && value.size() > 4096) return Notice(L"The value exceeds 4 KiB in UTF-8.",true);
        if (id == VarWrite && !Confirm(L"Save this variable? This replaces any existing value with the same name.")) return;
        if (id == VarDelete && !Confirm(L"Delete the selected variable permanently?")) return;

        if (!SignedPage() && id != SignOut)
        {
            client = std::make_shared<PwfClient>(Utf8(secret));
            ended = std::make_shared<EndSignal>();
            client->SetSessionEndedCallback([signal=ended](const std::string& code,const std::string&) {
                std::lock_guard<std::mutex> lock(signal->guard);
                signal->code = code;
            });
        }
        if (!client) return;
        auto api = client;
        auto user = Utf8(username);
        job = id;
        pending = std::async(std::launch::async,[=]() {
            Result r;
            try
            {
                auto& reply = r.reply;
                switch (id)
                {
                case Login: reply = account ? api->AccountLogin(user,password) : api->Login(key); break;
                case Register: reply = spare.empty() ? api->RegisterAccount(user,password,email)
                    : api->RegisterAccountWithKey(user,password,spare,email); break;
                case Trial:
                    reply = api->CreateTrial();
                    if (reply.Success()) reply = api->Login(Utf8(Field(reply.data,"trial_key")));
                    break;
                case Move:
                    reply = api->ResetHardwareId(key);
                    if (reply.Success()) reply = api->Login(key);
                    break;
                case Refresh: reply = api->GetAddons(); break;
                case Unlock: reply = api->RedeemAddon(addon); break;
                case Update: reply = api->CheckUpdate(Version); break;
                case ChangePass: reply = api->ChangeAccountPassword(user,current,next); break;
                case VarRead: reply = api->GetVariable(name); break;
                case VarList: reply = api->ListVariables(); break;
                case VarWrite: reply = api->SetVariable(name,value); break;
                case VarDelete: reply = api->DeleteVariable(name); break;
                case FileList:
                {
                    auto list = api->ListResources();
                    r.files = std::move(list.names);
                    reply = std::move(list);
                    break;
                }
                case Download:
                {
                    auto resource = api->GetResource(file);
                    if (resource.data.contains("is_module") && resource.data.at("is_module") != false && resource.data.at("is_module") != 0) r.error = L"Module downloads are disabled in this sample.";
                    else r.bytes = std::move(resource.bytes);
                    reply = std::move(resource);
                    break;
                }
                case SignOut: reply = api->Logout(); break;
                default: throw std::invalid_argument("Unknown operation");
                }
            }
            catch (...) { r.error = Failure(); }
            return r;
        });
        Lock(true);
        Notice(id == SignOut ? L"Signing out…" : L"Contacting PWF Auth…");
    }

    void SaveVerified(const std::vector<unsigned char>& bytes)
    {
        wchar_t path[MAX_PATH] = L"resource.bin";
        OPENFILENAMEW dialog{};
        dialog.lStructSize = sizeof(dialog);
        dialog.hwndOwner = hwnd;
        dialog.lpstrFile = path;
        dialog.nMaxFile = MAX_PATH;
        dialog.lpstrTitle = L"Save verified file to a new path";
        dialog.Flags = OFN_PATHMUSTEXIST|OFN_NOCHANGEDIR|OFN_DONTADDTORECENT;
        modal = true;
        const auto save = GetSaveFileNameW(&dialog);
        modal = false;
        if (!save || !Active()) return Notice(L"Download canceled.");
        HANDLE handle = CreateFileW(path,GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
        if (handle == INVALID_HANDLE_VALUE) return Notice(L"Choose a new file name in a writable folder.",true);
        DWORD written = 0;
        bool ok = WriteFile(handle,bytes.data(),static_cast<DWORD>(bytes.size()),&written,nullptr) && written == bytes.size();
        CloseHandle(handle);
        if (!ok) DeleteFileW(path);
        Notice(ok ? L"SHA-256 verified. File saved." : L"Could not save the file.",!ok);
    }

    void Reset(Text note,bool error)
    {
        client.reset();
        ended.reset();
        username.clear();
        secret.clear();
        summary = {};
        lastAddons = Json();
        Show(KeyTab);
        if (busy) Lock(true);
        Notice(std::move(note),error);
    }

    void Finish(const Result& result)
    {
        const auto& reply = result.reply;
        const auto& data = reply.data;
        if (job == SignOut)
        {
            if (result.error.empty() && reply.Success()) return Reset(L"Signed out.",false);
            return Reset(L"Signed out locally. The server did not confirm sign-out.",true);
        }
        if (!result.error.empty()) return Notice(result.error,true);
        if (!reply.Success())
        {
            auto code = reply.ErrorCode();
            if (SignedPage() && PwfClient::EndsSession(code)) return Reset(Reason(code),true);
            if (job == Move) ShowWindow(Control(Move),SW_HIDE);
            if (job == Login && page == KeyTab && (code == "HWID_MISMATCH" || code == "DEVICE_LIMIT"))
                ShowWindow(Control(Move),SW_SHOW);
            return Notice(Reason(code),true);
        }
        switch (job)
        {
        case Login: case Trial: case Move:
            summary = Overview(data,page == AccountTab,client->HeartbeatSeconds());
            if (summary.end) summary.remaining = TimeLeft(summary.end,NowSeconds()+client->ClockOffsetSeconds());
            if (!summary.account) username.clear();
            secret.clear();
            client->StartHeartbeat();
            Show(Home);
            Notice(L"Signed in. Session monitoring is active.");
            break;
        case Register:
            client.reset();
            Show(AccountTab);
            Notice(L"Account created. Enter your password to sign in.");
            break;
        case Unlock: case Refresh:
            SetWindowTextW(Control(AddKey),L"");
            UpdateList();
            Notice(job == Unlock ? L"Add-on redeemed." : L"Add-ons refreshed.");
            break;
        case Update:
            Notice(Flag(data,"update_available") ?
                L"App update available. " + Field(Child(data,"update"),"version") :
                L"No newer stable release for this app.");
            break;
        case ChangePass: Reset(L"Password changed. Sign in again.",false); break;
        case Download: SaveVerified(result.bytes); break;
        case FileList: case VarList:
        {
            std::vector<Text> rows;
            if (job == FileList)
                for (auto& f : result.files) rows.push_back(Wide(f));
            else
                for (const auto& pair : Child(data,"vars").items()) rows.push_back(Wide(pair.key()));
            Populate(rows);
            Notice(rows.empty() ? L"No items available." : L"Select an item from the list.");
            break;
        }
        case VarRead:
            SetWindowTextW(Control(VarValue),Field(data,"value").c_str());
            Notice(data.contains("value") && data.at("value").is_string() ? L"Value loaded." : L"No value found.");
            break;
        case VarDelete: case VarWrite:
            if (job == VarDelete) SetWindowTextW(Control(VarValue),L"");
            Populate({});
            Notice(job == VarDelete ? L"Variable deleted." : L"Variable saved.");
            break;
        default: break;
        }
    }

    void Close()
    {
        if (modal) return;
        closing = true;
        if (busy) return Notice(L"Waiting for the current request to finish…");
        if (Active()) Command(SignOut);
        else DestroyWindow(hwnd);
    }

    void Tick()
    {
        if (modal) return;
        if (SignedPage() && !Active() && job != SignOut)
        {
            std::string code;
            if (ended)
            {
                std::lock_guard<std::mutex> lock(ended->guard);
                code = ended->code;
            }
            Reset(code.empty() ? L"Session ended. Sign in again." : Reason(code),true);
        }
        if (busy && pending.wait_for(std::chrono::seconds(0)) == std::future_status::ready)
        {
            Lock(false);
            auto result = pending.get();
            if (closing) return Close();
            // The heartbeat may have revoked access while the request was in flight.
            if (client && (!SignedPage() || Active() || job == SignOut)) Finish(result);
        }
        if (GetTickCount64() < nextRefresh) return;
        nextRefresh = GetTickCount64() + 1000;
        UpdateList();
        if (page == Home && summary.end && Active())
        {
            auto left = TimeLeft(summary.end,NowSeconds() + client->ClockOffsetSeconds());
            if (left != summary.remaining)
            {
                auto& label = labels.at(remainingLabel);
                label.text = summary.remaining = left;
                InvalidateRect(hwnd,&label.bounds,FALSE);
            }
        }
    }

    static LRESULT CALLBACK Proc(HWND h,UINT msg,WPARAM wp,LPARAM lp)
    {
        auto self = reinterpret_cast<Window*>(GetWindowLongPtrW(h,GWLP_USERDATA));
        if (msg == WM_NCCREATE)
        {
            self = static_cast<Window*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
            self->hwnd = h;
            SetWindowLongPtrW(h,GWLP_USERDATA,reinterpret_cast<LONG_PTR>(self));
        }
        if (!self) return DefWindowProcW(h,msg,wp,lp);
        try
        {
            switch (msg)
            {
            case WM_ERASEBKGND: return 1;
            case WM_PAINT:
            {
                PAINTSTRUCT ps{};
                auto dc = BeginPaint(h,&ps);
                self->Paint(dc);
                EndPaint(h,&ps);
                return 0;
            }
            case WM_DRAWITEM:
                self->DrawButton(*reinterpret_cast<DRAWITEMSTRUCT*>(lp));
                return TRUE;
            case WM_CTLCOLOREDIT: case WM_CTLCOLORLISTBOX: case WM_CTLCOLORSTATIC:
                SetTextColor(reinterpret_cast<HDC>(wp),Ink);
                SetBkColor(reinterpret_cast<HDC>(wp),Entry);
                return reinterpret_cast<LRESULT>(self->field);
            case WM_COMMAND:
            {
                auto id = static_cast<Id>(LOWORD(wp));
                if (id == Items && HIWORD(wp) == LBN_SELCHANGE) self->SelectItem();
                if (HIWORD(wp) == EN_CHANGE)
                {
                    if ((id == Key || id == Secret) && self->Control(Move)) ShowWindow(self->Control(Move),SW_HIDE);
                    if (id == VarName && self->Control(VarValue)) SetWindowTextW(self->Control(VarValue),L"");
                }
                if (HIWORD(wp) == BN_CLICKED && id >= Portal && id <= Update && lp &&
                    reinterpret_cast<HWND>(lp) == self->Control(id)) self->Command(id);
                return 0;
            }
            case WM_TIMER: self->Tick(); return 0;
            case WM_CLOSE: self->Close(); return 0;
            case WM_DESTROY: KillTimer(h,1); PostQuitMessage(0); return 0;
            }
        }
        catch (...)
        {
            self->Notice(Failure(),true);
            return 0;
        }
        return DefWindowProcW(h,msg,wp,lp);
    }

    void Create(bool readEnvironment=false)
    {
        if (readEnvironment)
        {
            wchar_t buffer[65]{};
            if (GetEnvironmentVariableW(L"PWFAUTH_SECRET",buffer,65) == 64 && ValidSecret(buffer))
                secret = buffer;
            SecureZeroMemory(buffer,sizeof(buffer));
            SetEnvironmentVariableW(L"PWFAUTH_SECRET",nullptr);
        }
        WNDCLASSW cls{};
        cls.lpfnWndProc = Proc;
        cls.hCursor = LoadCursorW(nullptr,IDC_ARROW);
        cls.hInstance = GetModuleHandleW(nullptr);
        cls.lpszClassName = L"PWFAuthCpp";
        if (!RegisterClassW(&cls) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS)
            throw std::runtime_error("Window registration failed");
        RECT work{};
        SystemParametersInfoW(SPI_GETWORKAREA,0,&work,0);
        const int displayDpi = GetDpiForSystem();
        const int fit = std::min(MulDiv(work.right-work.left,96,Width+30),MulDiv(work.bottom-work.top,96,Height+60));
        Scale(std::min(displayDpi,std::max(72,fit)));
        auto bounds = Area(0,0,Width,Height);
        constexpr DWORD style = WS_CAPTION|WS_SYSMENU|WS_MINIMIZEBOX|WS_CLIPCHILDREN;
        AdjustWindowRectExForDpi(&bounds,style,FALSE,0,displayDpi);
        if (!CreateWindowExW(0,cls.lpszClassName,L"PWF Auth   /   C++ desktop",style,
            CW_USEDEFAULT,CW_USEDEFAULT,bounds.right-bounds.left,bounds.bottom-bounds.top,
            nullptr,nullptr,cls.hInstance,this)) throw std::runtime_error("Window creation failed");
        BOOL dark = TRUE;
        DwmSetWindowAttribute(hwnd,20,&dark,sizeof(dark));
        Show(KeyTab);
        if (!SetTimer(hwnd,1,100,nullptr)) throw std::runtime_error("Timer creation failed");
    }
};
}

int WINAPI wWinMain(HINSTANCE,HINSTANCE,PWSTR args,int show)
{
    using namespace desktop;
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_SYSTEM_AWARE);
    try
    {
        const Text command(args);
        const bool smoke = command == L"--ui-smoke";
        if (!PwfClient::ProtocolSelfTest())
        {
            if (!smoke && command != L"--self-test")
                MessageBoxW(nullptr,L"Cryptography self-test failed.",L"PWF Auth",MB_ICONERROR);
            return 1;
        }
        if (command == L"--self-test") return 0;
        Window window;
        window.Create(!smoke);
        if (smoke)
        {
            if (!window.Control(Login) || !window.Control(Key)) return 2;
            DestroyWindow(window.hwnd);
            return 0;
        }
        ShowWindow(window.hwnd,show);
        UpdateWindow(window.hwnd);
        MSG msg{};
        while (GetMessageW(&msg,nullptr,0,0) > 0)
        {
            if (msg.message == WM_KEYDOWN && msg.wParam == VK_RETURN)
            {
                auto focus = GetFocus();
                auto id = focus ? GetDlgCtrlID(focus) : 0;
                auto button = id >= Portal && id <= Update ? focus : window.Control(window.primary);
                if (button && IsWindowEnabled(button) && IsWindowVisible(button))
                    SendMessageW(button,BM_CLICK,0,0);
                continue;
            }
            if (!IsDialogMessageW(window.hwnd,&msg))
            {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        return static_cast<int>(msg.wParam);
    }
    catch (...) { return 3; }
}
