#include "addon_api.h"
#include <sqlite3.h>
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <format>
#include <random>
#include <string>
#include <string_view>
#include <vector>

constexpr const char* ADDON_ID = "bpa_offauth";
constexpr const char* ADDON_NAME = "Offline Auth";
constexpr const char* ADDON_VERSION = "0.1.2";
constexpr const char* CONFIG_FILE = "offauth.sqlite";

// How many server ticks of movement we let through right after a player joins.
// The server teleports the player to their real spawn position during this
// window, and cancelling that makes the client glitch.
constexpr int JOIN_GRACE_TICKS = 4;

// How often the "please log in" reminder is re-sent to frozen players.
constexpr std::chrono::milliseconds LOGIN_REMINDER_INTERVAL{1500};

constexpr std::string_view legalCharacters =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "abcdefghijklmnopqrstuvwxyz"
    "0123456789_";

bool IsValidChar(std::string_view password) {
    return password.find_first_not_of(legalCharacters) == std::string_view::npos;
}

// ---------- SHA-256 ----------
static std::string Sha256Hex(const std::string& data) {
    static const uint32_t K[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
    uint32_t h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                     0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    auto rotr = [](uint32_t x, int n) { return (x >> n) | (x << (32 - n)); };

    std::string msg = data;
    const uint64_t bitLen = static_cast<uint64_t>(data.size()) * 8;
    msg.push_back(static_cast<char>(0x80));
    while (msg.size() % 64 != 56) msg.push_back(0);
    for (int i = 7; i >= 0; --i) msg.push_back(static_cast<char>((bitLen >> (i * 8)) & 0xff));

    for (size_t off = 0; off < msg.size(); off += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            const unsigned char* p = reinterpret_cast<const unsigned char*>(&msg[off + i * 4]);
            w[i] = (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | p[3];
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i-15], 7) ^ rotr(w[i-15], 18) ^ (w[i-15] >> 3);
            uint32_t s1 = rotr(w[i-2], 17) ^ rotr(w[i-2], 19) ^ (w[i-2] >> 10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr(e,6) ^ rotr(e,11) ^ rotr(e,25);
            uint32_t ch = (e & f) ^ (~e & g);
            uint32_t t1 = hh + S1 + ch + K[i] + w[i];
            uint32_t S0 = rotr(a,2) ^ rotr(a,13) ^ rotr(a,22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
    }
    char out[65];
    for (int i = 0; i < 8; ++i) std::snprintf(out + i * 8, 9, "%08x", h[i]);
    return std::string(out, 64);
}

static std::string MakeSalt() {
    std::random_device rd;
    std::string salt;
    char buf[9];
    for (int i = 0; i < 4; ++i) {
        std::snprintf(buf, sizeof(buf), "%08x", rd());
        salt += buf;
    }
    return salt; // 32 hex chars
}

static std::string HashPassword(const std::string& salt, const std::string& password) {
    return Sha256Hex(salt + ":" + password);
}

// ---------- SQLite ----------
static sqlite3* db = nullptr;

static bool OpenDatabase() {
    if (sqlite3_open(CONFIG_FILE, &db) != SQLITE_OK) {
        std::fprintf(stderr, "[offauth] cannot open %s: %s\n", CONFIG_FILE, sqlite3_errmsg(db));
        sqlite3_close(db);
        db = nullptr;
        return false;
    }
    const char* sql =
        "CREATE TABLE IF NOT EXISTS accounts ("
        " username TEXT PRIMARY KEY COLLATE NOCASE,"
        " salt TEXT NOT NULL,"
        " hash TEXT NOT NULL);";
    char* err = nullptr;
    if (sqlite3_exec(db, sql, nullptr, nullptr, &err) != SQLITE_OK) {
        std::fprintf(stderr, "[offauth] schema error: %s\n", err ? err : "?");
        sqlite3_free(err);
        return false;
    }
    return true;
}

static void CloseDatabase() {
    if (db) { sqlite3_close(db); db = nullptr; }
}

static bool AccountExists(const std::string& username) {
    if (!db) return false;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db, "SELECT 1 FROM accounts WHERE username = ?1;", -1, &st, nullptr) != SQLITE_OK)
        return false;
    sqlite3_bind_text(st, 1, username.c_str(), -1, SQLITE_TRANSIENT);
    const bool exists = sqlite3_step(st) == SQLITE_ROW;
    sqlite3_finalize(st);
    return exists;
}

static bool CreateAccount(const std::string& username, const std::string& password) {
    if (!db) return false;
    const std::string salt = MakeSalt();
    const std::string hash = HashPassword(salt, password);
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db, "INSERT INTO accounts (username, salt, hash) VALUES (?1, ?2, ?3);",
                           -1, &st, nullptr) != SQLITE_OK)
        return false;
    sqlite3_bind_text(st, 1, username.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, salt.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 3, hash.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok;
}

static bool VerifyAccount(const std::string& username, const std::string& password) {
    if (!db) return false;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db, "SELECT salt, hash FROM accounts WHERE username = ?1;",
                           -1, &st, nullptr) != SQLITE_OK)
        return false;
    sqlite3_bind_text(st, 1, username.c_str(), -1, SQLITE_TRANSIENT);
    bool ok = false;
    if (sqlite3_step(st) == SQLITE_ROW) {
        const char* salt = reinterpret_cast<const char*>(sqlite3_column_text(st, 0));
        const char* hash = reinterpret_cast<const char*>(sqlite3_column_text(st, 1));
        if (salt && hash)
            ok = HashPassword(salt, password) == hash;
    }
    sqlite3_finalize(st);
    return ok;
}

using Clock = std::chrono::steady_clock;

struct FrozenState {
    std::string name;
    int graceTicks;                 // movement is allowed while this is > 0
    Clock::time_point nextReminder; // when to re-send the login prompt
};

std::vector<FrozenState> frozenPlayers;

constexpr const char* LOGIN_PROMPT = "Please use /register <password> or /login <password>";

std::string GetUsername(const bp_api* _api, bp_player* _player) {
    if (!_player) return {};
    const char* name = _api->player.getUsername(_player);
    return name ? std::string(name) : std::string();
}

FrozenState* FindFrozen(const std::string& _username) {
    auto it = std::ranges::find(frozenPlayers, _username, &FrozenState::name);
    return it != frozenPlayers.end() ? &*it : nullptr;
}

bool IsFrozenPlayer(const bp_api* _api, bp_player* _player) {
    if (!_player) return false;
    return FindFrozen(GetUsername(_api, _player)) != nullptr;
}

bool IsFrozenEntity(const bp_api* _api, bp_entity* _entity) {
    if (!_entity) return false;
    return IsFrozenPlayer(_api, _api->entity.toPlayer(_entity));
}

void UnfreezePlayer(const std::string& _username) {
    std::erase_if(frozenPlayers, [&](const FrozenState& f) { return f.name == _username; });
}

void FreezePlayer(const std::string& _username) {
    UnfreezePlayer(_username); // never keep duplicates
    frozenPlayers.push_back({_username, JOIN_GRACE_TICKS,
                             Clock::now() + LOGIN_REMINDER_INTERVAL});
}

// The player who ran the command. Returns NULL for the console or if no match.
bp_player* CommandPlayer(const bp_api* _api, const bp_cmd_action_ctx* _ctx) {
    bp_entity* executor = _api->cmd.getActionExecutor(_ctx);
    if (!executor)
        return nullptr;

    const int count = _api->server.getPlayerCount(_api);
    for (int i = 0; i < count; ++i) {
        bp_player* p = _api->server.getPlayerAt(_api, i);
        if (p && _api->player.getEntity(p) == executor)
            return p;
    }
    return nullptr;
}

bool IsValidString(std::string_view s) {
    return !s.empty() && s.find_first_not_of(legalCharacters) == std::string_view::npos;
}

void CmdRegister(const bp_api* _api, const bp_cmd_action_ctx* _ctx, void*) {
    bp_player* player = CommandPlayer(_api, _ctx);
    if (!player)
        return;

    const std::string username = GetUsername(_api, player);

    if (username.empty()) {
        _api->cmd.sendActionFeedback(_ctx, "Could not determine your username!");
        return;
    }

    const char* raw = nullptr;
    if (!_api->cmd.getStringArg(_ctx, "password", &raw) || !raw || !*raw) {
        _api->cmd.sendActionFeedback(_ctx, "No password!");
        return;
    }
    const std::string password = raw;

    if (!IsValidString(password)) {
        _api->cmd.sendActionFeedback(_ctx, "Password may only contain letters, digits and _ !");
        return;
    }

    if (AccountExists(username)) {
        _api->cmd.sendActionFeedback(_ctx, "Already registered! Use /login!");
        return;
    }

    if (!CreateAccount(username, password)) {
        _api->cmd.sendActionFeedback(_ctx, "Registration failed, please tell an admin.");
        return;
    }

    _api->cmd.sendActionFeedback(_ctx, std::format("Registered {}!", username).c_str());
    UnfreezePlayer(username);
}

void CmdLogin(const bp_api* _api, const bp_cmd_action_ctx* _ctx, void*) {
    bp_player* player = CommandPlayer(_api, _ctx);
    if (!player)
        return;

    const std::string username = GetUsername(_api, player);

    if (username.empty()) {
        _api->cmd.sendActionFeedback(_ctx, "Could not determine your username!");
        return;
    }

    const char* raw = nullptr;
    if (!_api->cmd.getStringArg(_ctx, "password", &raw) || !raw || !*raw) {
        _api->cmd.sendActionFeedback(_ctx, "No password!");
        return;
    }
    const std::string password = raw;

    if (!IsValidString(password)) {
        _api->cmd.sendActionFeedback(_ctx, "Password may only contain letters, digits and _ !");
        return;
    }

    if (!AccountExists(username)) {
        _api->cmd.sendActionFeedback(_ctx, "You're not registered! Use /register");
        return;
    }

    if (!VerifyAccount(username, password)) {
        _api->cmd.sendActionFeedback(_ctx, "Wrong password! Try again.");
        return;
    }

    _api->cmd.sendActionFeedback(_ctx, std::format("Logged in as {}!", username).c_str());
    UnfreezePlayer(username);
}

void RegisterCommands(const bp_api* _api) {
	auto& cmd = _api->cmd;

	// /register <password>
	bp_cmd_node* reg = cmd.makeNode("register", BP_CMD_LITERAL);
	cmd.setDescription(reg, "Register with password");
	bp_cmd_node* regPasswordArg = cmd.makeNode("password", BP_CMD_STRING);
	cmd.setAction(_api, regPasswordArg, CmdRegister, nullptr);
	cmd.addChild(reg, regPasswordArg);
	cmd.registerCommand(_api, reg);

	// /login <password>
	bp_cmd_node* login = cmd.makeNode("login", BP_CMD_LITERAL);
	cmd.setDescription(login, "Login with password");
	bp_cmd_node* loginPasswordArg = cmd.makeNode("password", BP_CMD_STRING);
	cmd.setAction(_api, loginPasswordArg, CmdLogin, nullptr);
	cmd.addChild(login, loginPasswordArg);
	cmd.registerCommand(_api, login);
}

void OnPlayerJoin(const bp_api* api, const bp_player_join_event* ev) {
    if (!ev->player)
        return;

    const char* rawName = api->player.getUsername(ev->player);
    printf("[debug] join player=%p rawName=%p len=%zu name='%s'\n",
           (void*)ev->player, (const void*)rawName,
           rawName ? strlen(rawName) : 0, rawName ? rawName : "(null)");
    // (needs <cstdio> and <cstring>)

    const auto username = GetUsername(api, ev->player);
    FreezePlayer(username);
    api->player.sendMessage(ev->player, LOGIN_PROMPT);
}

void OnPlayerLeave(const bp_api* api, const bp_player_leave_event* ev) {
    UnfreezePlayer(GetUsername(api, ev->player));
}

void OnPlayerChat(const bp_api* api, bp_player_chat_event* ev) {
    // Pass commands
	if (ev->message[0] == '/')
		return;
    if (IsFrozenPlayer(api, ev->player)) {
        api->player.sendMessage(ev->player, "Please log in to chat!");
        ev->cancel = true;
    }
}

void OnMovementAttempt(const bp_api* api, bp_player_move_event* ev) {
    FrozenState* frozen = FindFrozen(GetUsername(api, ev->player));
    if (!frozen)
        return;

    // Let the first couple of ticks through so the server's teleport to the
    // player's real start position doesn't get cancelled (that causes a glitch).
    if (frozen->graceTicks > 0)
        return;

    // Block movement while the player is frozen
    ev->cancel = true;
}

void OnEntityDamage(const bp_api* api, bp_entity_damage_event* ev) {
    // Frozen players can't hurt anything, and nothing can hurt (or knock back)
    // a frozen player.
    if (IsFrozenEntity(api, ev->entity) || IsFrozenEntity(api, ev->attacker))
        ev->cancel = true;
}

// Re-send the real block so the client doesn't keep a ghost block after a cancel
static void ResyncBlock(const bp_api* api, bp_world* world, bp_block_pos pos) {
    if (!world) return;
    api->world.sendBlockUpdate(world, pos, api->world.getBlock(world, pos));
}

void OnBlockBreak(const bp_api* api, bp_block_break_event* ev) {
    if (!IsFrozenPlayer(api, ev->player))
        return;
    ev->cancel = true;
    ResyncBlock(api, ev->world, ev->blockPos);
}

void OnBlockPlace(const bp_api* api, bp_block_place_event* ev) {
    if (!IsFrozenPlayer(api, ev->player))
        return;
    ev->cancel = true;
    ResyncBlock(api, ev->world, ev->blockPos);
}

void OnBlockUse(const bp_api* api, bp_block_use_event* ev) {
    if (IsFrozenPlayer(api, ev->player))
        ev->cancel = true;
}

void OnItemUse(const bp_api* api, bp_item_use_event* ev) {
    if (IsFrozenPlayer(api, ev->player))
        ev->cancel = true;
}

void OnServerTick(const bp_api* api, const bp_server_tick_event*) {
    if (frozenPlayers.empty())
        return;

    const auto now = Clock::now();
    const int count = api->server.getPlayerCount(api);
    for (int i = 0; i < count; ++i) {
        bp_player* player = api->server.getPlayerAt(api, i);
        if (!player)
            continue;

        FrozenState* frozen = FindFrozen(GetUsername(api, player));
        if (!frozen)
            continue;

        if (frozen->graceTicks > 0)
            --frozen->graceTicks;

        // Repeat the prompt so it can't scroll away or get lost in the chat
        if (now >= frozen->nextReminder) {
            api->player.sendMessage(player, LOGIN_PROMPT);
            frozen->nextReminder = now + LOGIN_REMINDER_INTERVAL;
        }
    }
}

void OnAddonLoad(const bp_api* api) {
    OpenDatabase();
    RegisterCommands(api);
}

void OnAddonUnload(const bp_api*) {
    CloseDatabase();
}

extern "C"
#ifdef _WIN32
    __declspec(dllexport)
#else
    __attribute__((visibility("default")))
#endif
        bp_addon_info bp_addon(const bp_api*) {
	bp_addon_info info{};
	info.id = ADDON_ID;
	info.name = ADDON_NAME;
	info.version = ADDON_VERSION;
	info.min_api_version = ADDON_API_VERSION,
	info.max_api_version = 0,
	info.events.playerJoin = OnPlayerJoin;
	info.events.playerLeave = OnPlayerLeave;
	info.events.playerChat = OnPlayerChat;
	info.events.playerMove = OnMovementAttempt;
	info.events.entityDamage = OnEntityDamage;
	info.events.blockBreak = OnBlockBreak;
	info.events.blockPlace = OnBlockPlace;
	info.events.blockUse = OnBlockUse;
	info.events.itemUse = OnItemUse;
	info.events.serverTick = OnServerTick;
	info.events.addonLoad = OnAddonLoad;
	info.events.addonUnload = OnAddonUnload;
	return info;
}