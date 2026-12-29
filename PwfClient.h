#pragma once

#include <nlohmann/json.hpp>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

// The license server could not be reached at all: offline, DNS, firewall, proxy or TLS.
class PwfNetworkError : public std::runtime_error
{
public:
    using std::runtime_error::runtime_error;
};

// A reply that is not the API's JSON: an empty body, or an HTML error page from a
// proxy or CDN. Status() is the HTTP status.
class PwfHttpError : public std::runtime_error
{
public:
    PwfHttpError(int status, const std::string& message)
        : std::runtime_error(message), status_(status) {}
    int Status() const { return status_; }

private:
    int status_;
};

// A reply failed independent server-signature or encrypted-envelope verification.
// Never unlock the application on an untrusted reply.
class PwfSecurityError : public std::runtime_error
{
public:
    using std::runtime_error::runtime_error;
};

// This PC has no Windows machine id (MachineGuid) to bind a license to. Login, AccountLogin and
// HardwareId() throw it rather than send a stand-in such as the computer name, which other PCs
// could share
class PwfHardwareIdError : public std::runtime_error
{
public:
    using std::runtime_error::runtime_error;
};

class PwfResponse
{
public:
    nlohmann::json data = nlohmann::json::object();
    std::string rawJson;
    bool isEnveloped = false;  // true = sealed by the license server
    int statusCode = 0;        // the HTTP status

    bool Success() const;
    std::string ErrorCode() const;
    std::string Message() const;

    static PwfResponse Parse(const std::string& body);
};

// A protected file from GetResource. bytes is the file, after its SHA-256 was checked;
// it stays empty after a refusal, so check Success() first. data keeps the reply's name,
// size, sha256, is_text and is_module, without the base64 copy of the file
class PwfResource : public PwfResponse
{
public:
    PwfResource() = default;
    explicit PwfResource(PwfResponse reply) : PwfResponse(std::move(reply)) {}

    std::vector<unsigned char> bytes;
};

// The list from ListResources. names stays empty after a refusal
class PwfResourceList : public PwfResponse
{
public:
    PwfResourceList() = default;
    explicit PwfResourceList(PwfResponse reply) : PwfResponse(std::move(reply)) {}

    std::vector<std::string> names;
};

class PwfClient
{
public:
    using SessionEndedCallback = std::function<void(const std::string&, const std::string&)>;

    explicit PwfClient(
        std::string appSecret,
        std::string baseUrl = "https://pwfauth.com",
        int timeoutMilliseconds = 15000,
        int maxHeartbeatFailures = 3,
        int maxRateLimitedBeats = 10);
    ~PwfClient();

    PwfClient(const PwfClient&) = delete;
    PwfClient& operator=(const PwfClient&) = delete;

    PwfResponse Login(const std::string& licenseKey);
    PwfResponse Heartbeat();
    PwfResponse CreateTrial();
    PwfResponse CheckUpdate(const std::string& version);
    PwfResponse GetAddons();
    PwfResponse RedeemAddon(const std::string& key);
    PwfResponse GetVariable(const std::string& name);
    PwfResponse SetVariable(const std::string& name, const std::string& value);
    PwfResponse DeleteVariable(const std::string& name);
    PwfResponse ListVariables();
    std::string SupportId() const;
    nlohmann::json Addons() const;
    static bool EndsSession(const std::string& code);
    PwfResponse Logout();

    // Moves a license to a new PC, instantly: unbinds the key from every computer it
    // is bound to (the next Login binds it here) and ends its sessions. The developer
    // decides whether self-service moves are allowed and the cooldown between two of
    // them (12 hours by default). Refusals: INVALID_KEY, KEY_NOT_ACTIVE, NO_HWID,
    // RATE_LIMITED or SELF_RESET_DISABLED.
    PwfResponse ResetHardwareId(const std::string& licenseKey, const std::string& reason = "");

    // ── Customer accounts (username + password instead of a key) ──
    // Only while the developer has customer accounts switched on for the app.

    // Creates an account. When the app's sign-up needs a licence key, use
    // RegisterAccountWithKey instead (this one is then refused with KEY_REQUIRED).
    // Refusals: USERNAME_EXISTS, KEY_REQUIRED, REGISTRATION_DISABLED, INVALID_INPUT.
    PwfResponse RegisterAccount(const std::string& username, const std::string& password,
        const std::string& email = "");
    // Creates an account that takes a licence key's time and device limit; the key is
    // used up (Login with it then answers KEY_REDEEMED). Refusals: INVALID_KEY,
    // KEY_ALREADY_USED, KEY_IN_USE, BANNED, PAUSED, EXPIRED, USERNAME_EXISTS.
    PwfResponse RegisterAccountWithKey(const std::string& username, const std::string& password,
        const std::string& licenseKey, const std::string& email = "");
    // Signs an account in and opens a session bound to this PC, exactly like Login:
    // call StartHeartbeat afterwards, the kill switch works the same way.
    // Refusals: INVALID_CREDENTIALS, BANNED, PAUSED, EXPIRED, HWID_MISMATCH, MAINTENANCE.
    PwfResponse AccountLogin(const std::string& username, const std::string& password);
    // Send a 15-minute code to the verified customer email. Success does not confirm delivery.
    PwfResponse ForgotPassword(const std::string& username, const std::string& email);
    // Reset a customer password with the emailed code. Sign in again afterwards.
    PwfResponse ResetPassword(const std::string& code, const std::string& newPassword);
    // Also supply the six-digit authenticator code as text when two-step verification is on.
    PwfResponse ResetPasswordWithOtp(const std::string& code, const std::string& newPassword, const std::string& otp);
    // Changes an account's password; every session of the account is signed out.
    PwfResponse ChangeAccountPassword(const std::string& username, const std::string& currentPassword,
        const std::string& newPassword);
    // Adds a licence key's time to an account and uses the key up (works while the
    // account has expired too). The reply has days_added, expires_at, days_remaining.
    // Refusals: INVALID_CREDENTIALS, INVALID_KEY, KEY_ALREADY_USED, KEY_IN_USE,
    // BANNED, PAUSED, ALREADY_LIFETIME.
    PwfResponse RedeemKey(const std::string& username, const std::string& password,
        const std::string& licenseKey);
    // The same for the account signed in with AccountLogin, through its session (no password).
    PwfResponse RedeemKey(const std::string& licenseKey);

    // Protected files: files your program needs that are kept on the server (App settings
    // → Files in the panel) and given only to a signed-in program, after Login or
    // AccountLogin. Each customer's copy carries their own mark, so the bytes and the
    // SHA-256 differ from one customer to the next. A file locked to an add-on goes only
    // to customers who have it

    // Fetches a file by its name in the panel. The SHA-256 the server sends is checked
    // before the bytes are returned: a mismatch throws PwfSecurityError. Refusals:
    // SESSION_EXPIRED, NOT_FOUND, RATE_LIMITED (60 an hour for a session, so fetch a file
    // once at start, not in a loop)
    PwfResource GetResource(const std::string& name);
    // The names of the files this customer can fetch. Refusals: SESSION_EXPIRED
    PwfResourceList ListResources();

    // Keeps the session alive AND obeys the kill switch. Only an encrypted reply counts
    // as an answer: maxHeartbeatFailures beats in a row without one (no reply, a plain
    // refusal, a forged plain success) end the session with NETWORK_LOST, or with
    // CLOCK_SKEW when the server kept refusing this computer's clock.
    void StartHeartbeat();
    void StopHeartbeat();
    void SetSessionEndedCallback(SessionEndedCallback callback);

    // When the server refuses a request because this computer's clock is wrong, shift
    // by the server's time and send it once more. On by default.
    void SetAutoCorrectClock(bool enabled);
    std::int64_t ClockOffsetSeconds() const;

    bool IsSignedIn() const;
    std::string SessionId() const;
    // The Windows MachineGuid this client binds licenses to (64-bit registry view). Throws
    // PwfHardwareIdError when Windows gives none
    std::string HardwareId() const;
    int HeartbeatSeconds() const;

    static bool ProtocolSelfTest();

private:
    class CryptoEnvelope;
    struct HttpReply
    {
        int status = 0;
        std::string body;
    };

    PwfResponse SendEnvelope(const std::wstring& path, const nlohmann::json& body);
    PwfResponse SendEnvelopeOnce(const std::wstring& path, const nlohmann::json& body);
    PwfResponse SendPlain(const std::wstring& path, const nlohmann::json& body);
    bool TryCorrectClock(const PwfResponse& reply);
    static PwfResponse ParseReply(const HttpReply& http);
    HttpReply HttpPost(const std::wstring& path, const std::string& body) const;
    HttpReply HttpPostTo(const std::string& origin, const std::wstring& path, const std::string& body,
        unsigned long& sendError) const;
    void BeginSession(const PwfResponse& reply, const std::string& key);
    std::string RequireSession() const;
    void UpdateAddons(const std::string& session, const PwfResponse& reply);
    PwfResponse Variable(const std::string& action, const std::string& name, const std::string& value);
    void HeartbeatLoop();
    void EndSession(const std::string& code, const std::string& message);

    std::string appSecret_;
    std::string baseUrl_;
    mutable std::atomic<int> activeOrigin_{ 0 };   // index in pwf_policy::Origins that answers here
    mutable std::atomic<bool> answered_{ false };  // some reply has arrived in this client
    std::string hardwareId_;
    int timeoutMilliseconds_;
    int maxHeartbeatFailures_;
    int maxRateLimitedBeats_;
    std::atomic<bool> autoCorrectClock_{ true };
    std::unique_ptr<CryptoEnvelope> crypto_;

    mutable std::mutex stateMutex_;
    std::string sessionId_;
    std::string licenseKey_;
    std::string supportId_;
    nlohmann::json addons_ = nlohmann::json::array();
    int heartbeatSeconds_ = 60;
    SessionEndedCallback sessionEnded_;

    std::thread heartbeatThread_;
    std::atomic<bool> stopHeartbeat_{ false };
    std::mutex heartbeatMutex_;
    std::condition_variable heartbeatWake_;
};
