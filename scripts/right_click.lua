-- right_click.lua - right click menu for ops and above (class 3+)
--
-- Sent to each op when they log in. Guests, registered users, VIPs and pingers get nothing.
-- The menu only types hub commands for the op, the hub still checks their rights every time.
-- Needs the hub build that passes $UserCommand on to ADC clients.
--
-- Each line: lowest class, where (USER = right click on a user, HUB = right click on the hub tab),
-- menu text (\\ starts a sub menu), hub command. %[nick] is the user clicked on,
-- %[line:X] asks for X first. Keep X one word.

local HUB, USER = 1, 2

local MENU = {
	{ 3, USER, "Info\\IP and host",               "!getinfo %[nick]" },
	{ 3, USER, "Info\\Rights and gags",           "!noinfo %[nick]" },
	{ 3, USER, "Kick",                            "!kick %[nick] %[line:Reason]" },
	{ 3, USER, "Drop (no ban)",                   "!drop %[nick] %[line:Reason]" },
	{ 3, USER, "Ban\\1 hour",                     "!ban_1h %[nick] %[line:Reason]" },
	{ 3, USER, "Ban\\1 day",                      "!ban_1d %[nick] %[line:Reason]" },
	{ 3, USER, "Ban\\1 week",                     "!ban_1w %[nick] %[line:Reason]" },
	{ 5, USER, "Ban\\Permanent",                  "!ban %[nick] %[line:Reason]" },
	{ 3, USER, "Gag\\Main chat, 1 hour",          "!gag %[nick] 1h" },
	{ 3, USER, "Gag\\Main chat and PM, 1 hour",   "!nochats %[nick] 1h" },
	{ 3, USER, "Gag\\Main chat and PM, 1 day",    "!nochats %[nick] 1d" },
	{ 3, USER, "Gag\\Remove gag",                 "!unnochats %[nick]" },
	{ 4, USER, "Account\\Show account",           "!reginfo %[nick]" },
	{ 4, USER, "Account\\Register (class 1)",     "!regnew %[nick] 1" },
	{ 4, USER, "Account\\Change class",           "!regclass %[nick] %[line:Class]" },

	{ 3, HUB,  "Hub\\Command help",               "!help" },
	{ 3, HUB,  "Hub\\List bans",                  "!lstban" },
	{ 5, HUB,  "Hub\\Unban nick",                 "!unbannick %[line:Nick]" },
	{ 5, HUB,  "Hub\\Unban IP",                   "!unbanip %[line:IP]" },
	{ 5, HUB,  "Hub\\Hub information",            "!hubinfo" },
}

local function class_of(nick)
	local ok, class = VH:GetUserClass(nick)
	return (ok and tonumber(class)) or 0
end

local function send_menu(nick)
	local class = class_of(nick)
	if class < 3 then return end
	for _, m in ipairs(MENU) do
		if class >= m[1] then
			VH:SendToUser("$UserCommand 1 " .. m[2] .. " " .. m[3] .. "$<%[mynick]> " .. m[4] .. "&#124;|", nick)
		end
	end
end

function Main()
	-- loaded while the hub is running: ops who are already online get it too
	local ok, list = VH:GetNickList()
	if ok and list then
		for nick in list:gsub("^%$NickList ", ""):gmatch("([^$|]+)%$%$") do
			pcall(send_menu, nick)
		end
	end
	return true
end

function VH_OnUserLogin(nick)
	pcall(send_menu, nick)
	return true
end
