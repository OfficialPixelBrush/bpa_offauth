#include "addon_api.h"
#include <algorithm>
#include <cstring>
#include <string>
#include <format>
#include <string_view>
#include <unordered_map>
#include <vector>

constexpr const char* ADDON_ID = "bpa_offauth";
constexpr const char* ADDON_NAME = "Offline Auth";
constexpr const char* ADDON_VERSION = "0.1.0";
constexpr const char* CONFIG_FILE = "offauth.sqlite";

constexpr std::string_view legalCharacters =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "abcdefghijklmnopqrstuvwxyz"
    "0123456789_";

bool IsValidChar(std::string_view password) {
    return password.find_first_not_of(legalCharacters) == std::string_view::npos;
}

std::vector<std::string> frozenPlayerNames;
std::unordered_map<std::string, std::string> usernamePasswordMap;

std::string GetUsername(const bp_api* _api, bp_player* _player) {
    if (!_player) return {};
    const char* name = _api->player.getUsername(_player);
    return name ? std::string(name) : std::string();
}

bool IsFrozenPlayer(const bp_api* _api, bp_player* _player) {
    if (!_player) return false;
    return std::ranges::find(frozenPlayerNames, GetUsername(_api, _player)) != frozenPlayerNames.end();
}

void FreezePlayer(const std::string& _username) {
    frozenPlayerNames.push_back(_username);
}

void UnfreezePlayer(const std::string& _username) {
    std::erase(frozenPlayerNames, _username);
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

    if (usernamePasswordMap.contains(username)) {
        _api->cmd.sendActionFeedback(_ctx, "Already registered! Use /login!");
        return;
    }

    // TODO: store a salted hash instead of the plaintext password
    usernamePasswordMap.emplace(username, password);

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

    auto it = usernamePasswordMap.find(username);
    if (it == usernamePasswordMap.end()) {
        _api->cmd.sendActionFeedback(_ctx, "You're not registered! Use /register");
        return;
    }

    if (it->second != password) {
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
    api->player.sendMessage(ev->player, "Please use /register <password> or /login <password>");
}

void OnPlayerLeave(const bp_api* api, const bp_player_leave_event* ev) {
    UnfreezePlayer(GetUsername(api, ev->player));
}

void OnPlayerChat(const bp_api* api, bp_player_chat_event* ev) {
    // Pass commands
	if (ev->message[0] == '/')
		return;
    api->player.sendMessage(ev->player, "Please log in to chat!");
    // Block messages while the player is frozen
    if (IsFrozenPlayer(api, ev->player)) {
        api->player.sendMessage(ev->player, "Please log in to chat!");
        ev->cancel = true;
    }
}

void OnMovementAttempt(const bp_api* api, bp_player_move_event* ev) {
    // Block movement while the player is frozen
    if (IsFrozenPlayer(api, ev->player))
        ev->cancel = true;
}

void OnAddonLoad(const bp_api* api) {
    // Save stuff
    RegisterCommands(api);
}

void OnAddonUnload(const bp_api*) {
    // Save + unload stuff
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
	info.events.addonLoad = OnAddonLoad;
	info.events.addonUnload = OnAddonUnload;
	return info;
}