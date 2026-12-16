-- pinger_drop.lua - disconnects any hublist pinger that is still in the hub a minute after it logs in
--
-- Some pingers stay for almost an hour. This closes their connection, no kick and no ban,
-- so they can come back for the next check. Only users with pinger class (-1), nobody else.

local STAY = 60   -- seconds a pinger may stay
local GAP = 600   -- at least this long between two drops of the same pinger, in case it comes straight back

local due = {}    -- nick = time to drop it
local last = {}   -- nick = time it was last dropped

local function is_pinger(nick)
	local ok, class = VH:GetUserClass(nick)
	return ok and tonumber(class) == -1
end

local function watch(nick)
	if is_pinger(nick) then
		due[nick] = math.max(os.time() + STAY, (last[nick] or 0) + GAP)
	end
end

function Main()
	-- script loaded while the hub is running: pingers already in the hub
	local ok, list = VH:GetNickList()
	if ok and list then
		for nick in list:gsub("^%$NickList ", ""):gmatch("([^$|]+)") do
			watch(nick)
		end
	end
	return true
end

function VH_OnUserLogin(nick)
	watch(nick)
	return true
end

function VH_OnUserLogout(nick)
	due[nick] = nil
	return true
end

function VH_OnTimer()
	local now, drop = os.time(), {}
	for nick, at in pairs(due) do
		if now >= at then drop[#drop + 1] = nick end
	end
	for _, nick in ipairs(drop) do
		due[nick] = nil
		if is_pinger(nick) and VH:Disconnect(nick, 1000) then
			last[nick] = now
		end
	end
	for nick, at in pairs(last) do -- forget old ones
		if now - at > GAP then last[nick] = nil end
	end
	return true
end
