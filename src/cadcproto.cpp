/*
	Copyright (C) 2006-2026 Verlihub Team, info at verlihub dot net

	Verlihub is free software; You can redistribute it
	and modify it under the terms of the GNU General
	Public License as published by the Free Software
	Foundation, either version 3 of the license, or at
	your option any later version.

	Verlihub is distributed in the hope that it will be
	useful, but without any warranty, without even the
	implied warranty of merchantability or fitness for
	a particular purpose. See the GNU General Public
	License for more details.

	Please see https://www.gnu.org/licenses/ for a copy
	of the GNU General Public License.
*/

#ifdef HAVE_CONFIG_H
	#include <config.h>
#endif

#include "cadcproto.h"
#include "cserverdc.h"
#include "cconndc.h"
#include "creglist.h"
#include "creguserinfo.h"
#include "cbanlist.h"
#include "cmessagedc.h"
#include "cuser.h"
#include "cconntypes.h"
#include "i18n.h"
#include <gcrypt.h>
#include <sstream>
#include <cstring>
#include <cctype>

namespace nVerliHub {
	using namespace nSocket;
	using namespace nTables;
	using namespace nEnums;

	namespace nProtocol {

/*
	message parser, adc line is split by protocol handler
*/

cMessageADC::cMessageADC():
	cMessageParser(1)
{
	SetClassName("cMessageADC");
}

int cMessageADC::Parse()
{
	mLen = mStr.size();
	mType = eDC_UNKNOWN; // note: profiler of server counts adc messages as unknown nmdc type
	return mType;
}

bool cMessageADC::SplitChunks()
{
	return true;
}

/*
	protocol
*/

cADCProto::cADCProto(cServerDC *serv):
	mS(serv)
{
	SetClassName("cADCProto");
	InitHash();
}

cADCProto::~cADCProto()
{
	mUsers.clear();
	mBySID.clear();
}

cMessageParser *cADCProto::CreateParser()
{
	return new cMessageADC;
}

void cADCProto::DeleteParser(cMessageParser *parser)
{
	if (parser)
		delete parser;
}

unsigned int cADCProto::UserCount() const
{
	unsigned int count = 0;

	for (const auto &it: mUsers) {
		if (it.second.mState == eST_NORMAL)
			count++;
	}

	return count;
}

/*
	helpers
*/

string cADCProto::Escape(const string &str)
{
	string res;
	res.reserve(str.size());

	for (const char c: str) {
		switch (c) {
			case '\\':
				res.append("\\\\");
				break;
			case ' ':
				res.append("\\s");
				break;
			case '\n':
				res.append("\\n");
				break;
			case '\r': // note: nmdc text uses windows line ends
				break;
			default:
				res.append(1, c);
				break;
		}
	}

	return res;
}

string cADCProto::Unescape(const string &str)
{
	string res;
	res.reserve(str.size());

	for (size_t pos = 0; pos < str.size(); pos++) {
		if ((str[pos] == '\\') && ((pos + 1) < str.size())) {
			pos++;

			switch (str[pos]) {
				case 's':
					res.append(1, ' ');
					break;
				case 'n':
					res.append(1, '\n');
					break;
				default:
					res.append(1, str[pos]); // note: also backslash
					break;
			}
		} else {
			res.append(1, str[pos]);
		}
	}

	return res;
}

string cADCProto::NmdcEscape(const string &str)
{
	string res;
	res.reserve(str.size());

	for (const char c: str) {
		if (c == '$')
			res.append("&#36;");
		else if (c == '|')
			res.append("&#124;");
		else
			res.append(1, c);
	}

	return res;
}

string cADCProto::NmdcUnescape(const string &str)
{
	string res(str);
	size_t pos;

	while ((pos = res.find("&#36;")) != res.npos)
		res.replace(pos, 5, "$");

	while ((pos = res.find("&#124;")) != res.npos)
		res.replace(pos, 6, "|");

	return res;
}

string cADCProto::UserCommand(const string &data) // type context title$command, as in nmdc: 1 5 Kick\With reason$<%[mynick]> !kick %[nick] %[line:Reason]&#124;
{
	static const char *params[][2] = {
		{"%[nick]", "%[userNI]"},
		{"%[mynick]", "%[myNI]"},
		{"%[ip]", "%[userI4]"}
	};

	istringstream is(data);
	unsigned int type = 0, context = 0;

	if (!(is >> type >> context) || (type > 2)) // note: 255 removes all commands, adc can only remove by name
		return "";

	context &= 15; // note: hub, user, search and file list, same bits in both protocols

	if (!context)
		return "";

	string rest;
	getline(is, rest);

	if (type == 0) // separator
		return "ICMD - CT" + StringFrom((unsigned __int64)context) + " SP1";

	const size_t pos = rest.find('$');

	if (pos == rest.npos)
		return "";

	string title, text(NmdcUnescape(rest.substr(pos + 1))), out;

	for (const char c: NmdcUnescape(rest.substr(0, pos))) { // note: sub menus are separated by slash in adc
		if (c == '\\')
			title.append(1, '/');
		else if (c == '/')
			title.append("//");
		else if ((c != ' ') || title.size())
			title.append(1, c);
	}

	while (title.size() && (title[title.size() - 1] == ' '))
		title.erase(title.size() - 1);

	if (title.empty())
		return "";

	static const string chat("<%[mynick]> ");
	size_t start = 0;

	while (start < text.size()) {
		size_t end = text.find('|', start);

		if (end == text.npos)
			end = text.size();

		string line(text.substr(start, end - start));
		start = end + 1;

		if (line.empty())
			continue;

		if (line.compare(0, chat.size(), chat) != 0) // note: only main chat commands are known
			return "";

		line.erase(0, chat.size());

		for (const auto &par: params) {
			const string from(par[0]), to(par[1]);

			for (size_t at = line.find(from); at != line.npos; at = line.find(from, at + to.size()))
				line.replace(at, from.size(), to);
		}

		out.append("BMSG %[mySID] " + Escape(line) + '\n');
	}

	if (out.empty())
		return "";

	return "ICMD " + Escape(title) + " CT" + StringFrom((unsigned __int64)context) + " TT" + Escape(out) + ((type == 2) ? " CO1" : "");
}

string cADCProto::Base32Encode(const string &data)
{
	static const char abc[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"; // note: base32 without padding
	string res;
	unsigned int buf = 0, bits = 0;

	for (const unsigned char c: data) {
		buf = ((buf << 8) | c);
		bits += 8;

		while (bits >= 5) {
			res.append(1, abc[(buf >> (bits - 5)) & 31]);
			bits -= 5;
		}
	}

	if (bits)
		res.append(1, abc[(buf << (5 - bits)) & 31]);

	return res;
}

bool cADCProto::Base32Decode(const string &str, string &data)
{
	data.clear();
	unsigned int buf = 0, bits = 0;

	for (const char c: str) {
		unsigned int val;

		if ((c >= 'A') && (c <= 'Z'))
			val = c - 'A';
		else if ((c >= '2') && (c <= '7'))
			val = c - '2' + 26;
		else
			return false;

		buf = ((buf << 5) | val);
		bits += 5;

		if (bits >= 8) {
			data.append(1, char((buf >> (bits - 8)) & 255));
			bits -= 8;
		}
	}

	return true;
}

bool cADCProto::InitHash()
{
	static bool done = false;

	if (done)
		return true;

	if (!gcry_check_version(NULL))
		return false;

	gcry_control(GCRYCTL_DISABLE_SECMEM, 0);
	gcry_control(GCRYCTL_INITIALIZATION_FINISHED, 0);
	done = true;
	return true;
}

bool cADCProto::Tiger(const string &data, string &hash)
{
	if (!InitHash())
		return false;

	unsigned char out[24];
	gcry_md_hash_buffer(GCRY_MD_TIGER1, out, data.data(), data.size()); // note: tiger with 0x01 padding, same as adc and tiger tree hash use
	hash.assign((const char*)out, sizeof(out));
	return true;
}

bool cADCProto::IsIP4(const string &addr) const
{
	return (addr.size() && (addr.find(':') == addr.npos) && (addr.find('.') != addr.npos));
}

string cADCProto::NewSID()
{
	string sid, raw(3, '\0');

	for (unsigned int tries = 0; tries < 1000; tries++) {
		gcry_randomize(&raw[0], raw.size(), GCRY_STRONG_RANDOM);
		sid = Base32Encode(raw).substr(0, 4); // note: 20 bits

		if ((sid != "AAAA") && (mBySID.find(sid) == mBySID.end()) && (mSIDNick.find(sid) == mSIDNick.end()))
			return sid;
	}

	return "";
}

cADCProto::sUser *cADCProto::UserOfNick(const string &nick)
{
	for (auto &it: mUsers) {
		if ((it.second.mState >= eST_LOGIN) && (it.second.mNick == nick))
			return &it.second;
	}

	return nullptr;
}

string cADCProto::SIDOfNick(const string &nick, bool create)
{
	if (nick.empty())
		return "";

	const sUser *user = UserOfNick(nick);

	if (user)
		return user->mSID;

	const auto it = mNickSID.find(nick);

	if (it != mNickSID.end())
		return it->second;

	if (!create || !mS->mUserList.ContainsNick(nick)) // note: only users and bots that are in user list
		return "";

	const string sid(NewSID());

	if (sid.empty())
		return "";

	mNickSID[nick] = sid;
	mSIDNick[sid] = nick;
	return sid;
}

string cADCProto::NickOfSID(const string &sid)
{
	const auto it = mBySID.find(sid);

	if (it != mBySID.end()) {
		const auto user = mUsers.find(it->second);
		return ((user != mUsers.end()) ? user->second.mNick : "");
	}

	const auto other = mSIDNick.find(sid);
	return ((other != mSIDNick.end()) ? other->second : "");
}

string cADCProto::UserType(const string &nick)
{
	int type = 0;

	if (mS->mOpList.ContainsNick(nick) || (nick == mS->mC.opchat_name)) // note: bots with operator class (hub bot, opchat, script bots of class oplist_class and up) are shown as operator, not bot, so they get the operator icon and adc clients open their messages in a pm window like nmdc clients do
		type |= 4; // note: operator icon in client
	else if (mS->mRobotList.ContainsNick(nick))
		type |= 1; // note: bot

	if (!type) {
		cUser *user = mS->mUserList.GetUserByNick(nick);

		if (user && (user->mMyINFO.find("<Android-DC++") != user->mMyINFO.npos))
			type |= 4; // note: android-dc++ app users get the operator icon only, display only, their class and rights don't change
		else if (user && (user->mClass >= eUC_REGUSER))
			type |= 2; // note: registered
	}

	return (type ? StringFrom(type) : "");
}

string cADCProto::BuildInf(const sUser &user)
{
	string res("BINF ");
	res.append(user.mSID);

	for (const auto &it: user.mInf) {
		res.append(1, ' ');
		res.append(it.first);
		res.append(it.second);
	}

	const string type(UserType(user.mNick));

	if (type.size())
		res.append(" CT" + type);

	return res;
}

string cADCProto::BuildMyINFO(const sUser &user)
{
	auto field = [&user](const char *code) -> string {
		const auto it = user.mInf.find(code);
		return ((it != user.mInf.end()) ? Unescape(it->second) : "");
	};

	string client(field("AP")), version(field("VE"));

	if (client.empty()) { // note: older clients put name and version together
		const size_t pos = version.rfind(' ');

		if (pos != version.npos) {
			client = version.substr(0, pos);
			version = version.substr(pos + 1);
		} else {
			client = "ADC";
		}
	}

	for (auto &c: client) { // note: space and comma would break nmdc tag
		if ((c == ' ') || (c == ','))
			c = '_';
	}

	const string hn(field("HN")), hr(field("HR")), ho(field("HO")), sl(field("SL"));
	const bool active = (user.mInf.count("I4") && HasFeature(user, "TCP4"));
	string tag("<" + client + " V:" + version + ",M:" + (active ? "A" : "P"));
	tag.append(",H:" + (hn.size() ? hn : "0") + '/' + (hr.size() ? hr : "0") + '/' + (ho.size() ? ho : "0"));
	tag.append(",S:" + (sl.size() ? sl : "0") + '>');

	string speed("1"), share(field("SS")); // note: speed in mbit from upload speed
	const string us(field("US"));

	if (us.size()) {
		const unsigned long long bytes = strtoull(us.c_str(), NULL, 10);

		if (bytes >= 125000)
			speed = StringFrom(bytes / 125000);
	}

	if (share.empty() || (share.find_first_not_of("0123456789") != share.npos))
		share = "0";

	string res("$MyINFO $ALL ");
	res.append(user.mNick);
	res.append(1, ' ');
	res.append(NmdcEscape(field("DE") + tag));
	res.append("$ $");
	res.append(speed);
	res.append(1, '\x1');
	res.append(1, '$');
	res.append(NmdcEscape(field("EM")));
	res.append(1, '$');
	res.append(share);
	res.append(1, '$');
	return res;
}

bool cADCProto::HasFeature(const sUser &user, const string &feat) const
{
	const auto it = user.mInf.find("SU");

	if (it == user.mInf.end())
		return false;

	const string &su = it->second;
	size_t start = 0;

	while (start <= su.size()) {
		size_t end = su.find(',', start);

		if (end == su.npos)
			end = su.size();

		if (su.compare(start, end - start, feat) == 0)
			return true;

		start = end + 1;
	}

	return false;
}

void cADCProto::Send(cConnDC *conn, const string &line)
{
	if (!conn || !conn->ok || !conn->mWritable)
		return;

	conn->SendRaw(line, !mBatch); // note: hub output is flushed once at end of it
}

void cADCProto::SendToADC(const string &line, const cConnDC *except)
{
	for (auto &it: mUsers) {
		if ((it.second.mState == eST_NORMAL) && (it.first != except))
			Send(it.first, line);
	}
}

void cADCProto::Status(cConnDC *conn, unsigned int sev, unsigned int code, const string &msg, const string &extra)
{
	ostringstream os;
	os << "ISTA " << sev << (code < 10 ? "0" : "") << code << ' ' << Escape(msg);

	if (extra.size())
		os << ' ' << extra;

	if (sev == 2) {
		auto it = mUsers.find(conn);

		if (it != mUsers.end())
			it->second.mFailed = true;
	}

	Send(conn, os.str());
}

void cADCProto::OnHubClose(cConnDC *conn, int reason, const string &redirect)
{
	auto it = mUsers.find(conn);

	if ((it == mUsers.end()) || it->second.mFailed)
		return;

	sUser &user = it->second;
	user.mFailed = true;
	const bool flush = !mBatch;
	mBatch = true;

	if (user.mState == eST_NORMAL) { // note: kick or redirect of logged in user
		string quit("IQUI " + user.mSID);

		if (user.mLastMsg.size())
			quit.append(" MS" + Escape(user.mLastMsg));

		if (redirect.size())
			quit.append(" RD" + Escape(redirect));

		Send(conn, quit);
	} else {
		unsigned int code = 0;
		string extra;

		switch (reason) {
			case eCR_PASSWORD:
				code = 23;
				break;
			case eCR_BADNICK:
				code = 21;
				break;
			case eCR_SELF:
				code = 24;
				break;
			case eCR_USERLIMIT:
			case eCR_HUB_LOAD:
				code = 11;
				break;
			case eCR_KICKED:
			case eCR_RECONNECT:
				code = 32;
				break;
			case eCR_INVALID_USER:
				code = 30;
				break;
			default:
				code = 0;
				break;
		}

		if (redirect.size())
			extra = "RD" + Escape(redirect);

		Status(conn, 2, code, (user.mLastMsg.size() ? user.mLastMsg : _("Connection closed by hub")), extra);
	}

	mBatch = !flush;

	if (flush)
		conn->SendRaw("", true, false);
}

void cADCProto::Fail(cConnDC *conn, unsigned int code, const string &msg, int reason, const string &extra)
{
	if (!conn)
		return;

	if (conn->Log(2))
		conn->LogStream() << "ADC closing: " << code << ' ' << msg << endl;

	Status(conn, 2, code, msg, extra);
	conn->CloseNice(1000, reason);
}

bool cADCProto::Allowed(sUser &user, unsigned int right, int flood, const string &line)
{
	cConnDC *conn = user.mConn;

	if (!conn->mpUser)
		return false;

	if (conn->CheckProtoFlood(line, flood)) // note: also takes flood action, like nmdc
		return false;

	if (right && !conn->mpUser->Can(right, mS->mTime.Sec(), 0))
		return false;

	return true;
}

void cADCProto::Feed(cConnDC *conn, const string &data)
{
	if (!conn || !conn->ok)
		return;

	if (conn->Log(4))
		conn->LogStream() << "ADC as NMDC: " << data << endl;

	cMessageDC msg;
	msg.mStr = data;
	msg.Parse();
	mS->mP.TreatMsg(&msg, conn);
}

/*
	connection
*/

int cADCProto::OnNewConn(cConnDC *conn)
{
	if (!conn)
		return -1;

	if (conn->mTLSVer.empty() || (conn->mTLSVer == "0.0")) { // note: adcs only build, plain adc is always refused, tls_only_mode is not needed
		Fail(conn, 40, _("This hub supports only TLS-encrypted connections."), eCR_NOREDIR);
		return 0; // note: connection closes by itself
	}

	conn->SetGeoZone();

	if (mS->mSysLoad >= eSL_RECOVERY) {
		Fail(conn, 10, _("Hub is currently unable to service your request, please try again in a few minutes."), eCR_HUB_LOAD);
		return 0;
	}

	if (mS->mBanList->IsIPTempBanned(conn->AddrToNumber())) {
		auto *tban = mS->mBanList->mTempIPBanlist.GetByHash(conn->AddrToNumber());

		if (tban && (tban->mUntil > mS->mTime.Sec())) {
			ostringstream os;
			os << "TL" << (tban->mUntil - mS->mTime.Sec());
			Fail(conn, 32, tban->mReason, eCR_KICKED, os.str());
			return 0;
		}

		mS->mBanList->DelIPTempBan(conn->AddrToNumber()); // note: ban expired
	}

	sUser user;
	user.mConn = conn;
	mUsers[conn] = user;

	if (conn->Log(3))
		conn->LogStream() << "ADC connection started, TLS " << conn->mTLSVer << endl;

	return 0;
}

void cADCProto::OnClose(cConnDC *conn)
{
	auto it = mUsers.find(conn);

	if (it == mUsers.end())
		return;

	if (it->second.mSID.size())
		mBySID.erase(it->second.mSID);

	mUsers.erase(it); // note: hub already sent $Quit to everyone, translated to IQUI for adc users
}

/*
	messages from adc client
*/

int cADCProto::TreatMsg(cMessageParser *msg, cAsyncConn *aconn)
{
	cConnDC *conn = (cConnDC*)aconn;

	if (!msg || !conn || !conn->ok)
		return -1;

	string line(msg->mStr);

	if (line.size() && (line[line.size() - 1] == '\r'))
		line.erase(line.size() - 1);

	if (line.empty()) // note: keep alive
		return 0;

	auto it = mUsers.find(conn);

	if (it == mUsers.end()) // note: connection was not started
		return -1;

	sUser &user = it->second;
	vector<string> tok;
	size_t start = 0;

	while (start <= line.size()) {
		size_t end = line.find(' ', start);

		if (end == line.npos)
			end = line.size();

		tok.push_back(line.substr(start, end - start));
		start = end + 1;
	}

	if (tok[0].size() != 4) {
		Fail(conn, 40, _("Invalid command"), eCR_SYNTAX);
		return -1;
	}

	switch (user.mState) {
		case eST_PROTOCOL:
			if (tok[0] == "HSUP")
				return OnSup(user, tok);

			break;

		case eST_IDENTIFY:
			if (tok[0] == "BINF")
				return OnLoginInf(user, tok);

			break;

		case eST_VERIFY:
			if (tok[0] == "HPAS")
				return OnPas(user, tok);

			break;

		case eST_LOGIN:
			return 0; // note: nmdc login is done in one go, nothing comes meanwhile

		case eST_NORMAL:
			return OnNormal(user, tok, line);
	}

	Fail(conn, 44, _("Invalid state"), eCR_LOGIN_ERR, "FC" + tok[0]);
	return -1;
}

int cADCProto::OnSup(sUser &user, const vector<string> &tok)
{
	bool base = false, tigr = false, ping = false;
	user.mUserCmd = false;

	for (size_t pos = 1; pos < tok.size(); pos++) {
		if ((tok[pos] == "ADBASE") || (tok[pos] == "ADBAS0"))
			base = true;
		else if (tok[pos] == "ADTIGR")
			tigr = true;
		else if (tok[pos] == "ADPING") // note: hublist pinger, adc-ext 3.4
			ping = true;
		else if ((tok[pos] == "ADUCM0") || (tok[pos] == "ADUCMD")) // note: user commands, adc-ext, right click menu
			user.mUserCmd = true;
	}

	if (!base) {
		Fail(user.mConn, 45, _("BASE support is required"), eCR_LOGIN_ERR, "FCBASE");
		return -1;
	}

	user.mNoTigr = (!tigr && !ping); // note: some pingers only announce base, they get hub info, tigr is required first at login
	user.mSID = NewSID();

	if (user.mSID.empty()) {
		Fail(user.mConn, 11, _("Hub is full"), eCR_USERLIMIT);
		return -1;
	}

	mBySID[user.mSID] = user.mConn;
	Send(user.mConn, (ping ? "ISUP ADBASE ADTIGR ADPING" : "ISUP ADBASE ADTIGR"));
	Send(user.mConn, "ISID " + user.mSID);

	string inf("IINF CT32 AP"); // note: software name in ap and version in ve, as adc clients and pingers expect
	inf.append(Escape(HUB_SOFTWARE_NAME));
	inf.append(" VE");
	inf.append(Escape(HUB_VERSION_VERS));
	inf.append(" NI");
	inf.append(Escape(mS->mC.hub_name));

	if (mS->mC.hub_desc.size()) {
		inf.append(" DE");
		inf.append(Escape(mS->mC.hub_desc));
	}

	{ // note: hub details, same values as nmdc $HubINFO, sent to everyone because some pingers don't announce ping, then login goes on as for any user, pinger class accounts stay hidden as on nmdc
		if (mS->mC.hub_host.size())
			inf.append(" HH" + Escape(mS->mC.hub_host)); // note: adc url, for example adcs://host:port

		if (mS->mC.hub_owner.size())
			inf.append(" OW" + Escape(mS->mC.hub_owner));

		inf.append(" UC" + StringFrom((unsigned __int64)mS->mUserCountTot));
		inf.append(" SS" + StringFrom((unsigned __int64)mS->mTotalShare));
		unsigned __int64 minshare = mS->mC.min_share;

		if (mS->mC.min_share_use_hub > minshare)
			minshare = mS->mC.min_share_use_hub;

		if (minshare) // note: setting is in mb, ping field in bytes
			inf.append(" MS" + StringFrom((unsigned __int64)(1024 * 1024) * minshare));

		cConnType *type = mS->mConnTypes->FindConnType("default");

		if (type && (type->mTagMinSlots > 0))
			inf.append(" ML" + StringFrom((unsigned __int64)type->mTagMinSlots));

		const unsigned __int64 maxusers = (((unsigned __int64)mS->mC.max_users[0] < (unsigned __int64)mS->mC.max_users_total) ? (unsigned __int64)mS->mC.max_users[0] : (unsigned __int64)mS->mC.max_users_total); // note: main zone first, as in $HubINFO

		if (maxusers)
			inf.append(" MC" + StringFrom(maxusers));

		if (mS->mTime.Sec() > mS->mStartTime.Sec())
			inf.append(" UP" + StringFrom((unsigned __int64)(mS->mTime.Sec() - mS->mStartTime.Sec())));
	}

	Send(user.mConn, inf);
	user.mState = eST_IDENTIFY;
	return 0;
}

int cADCProto::OnLoginInf(sUser &user, const vector<string> &tok)
{
	cConnDC *conn = user.mConn;

	if (user.mNoTigr) {
		Fail(conn, 47, _("TIGR support is required"), eCR_LOGIN_ERR, "FCTIGR");
		return -1;
	}

	if ((tok.size() < 2) || (tok[1] != user.mSID)) {
		Fail(conn, 40, _("Invalid SID"), eCR_LOGIN_ERR);
		return -1;
	}

	user.mInf.clear();

	for (size_t pos = 2; pos < tok.size(); pos++) {
		if (tok[pos].size() < 2)
			continue;

		user.mInf[tok[pos].substr(0, 2)] = tok[pos].substr(2);
	}

	string cid, pid, hash; // check cid and pid

	if (!Base32Decode(user.mInf["ID"], cid) || (cid.size() != 24)) {
		Fail(conn, 43, _("Invalid CID"), eCR_LOGIN_ERR, "FLID");
		return -1;
	}

	if (!Base32Decode(user.mInf["PD"], pid) || (pid.size() != 24) || !Tiger(pid, hash) || (hash != cid)) {
		Fail(conn, 27, _("Invalid PID"), eCR_LOGIN_ERR, "FLPD");
		return -1;
	}

	user.mInf.erase("PD"); // note: pid is never sent to others
	user.mInf.erase("CT"); // note: user type is set by hub
	user.mCID = user.mInf["ID"];

	for (const auto &it: mUsers) {
		if ((it.first != conn) && (it.second.mState >= eST_LOGIN) && (it.second.mCID == user.mCID)) {
			Fail(conn, 24, _("CID taken"), eCR_SELF);
			return -1;
		}
	}

	user.mNick = Unescape(user.mInf["NI"]);

	if (user.mNick.empty()) {
		Fail(conn, 21, _("Invalid nick"), eCR_BADNICK);
		return -1;
	}

	if (user.mInf.count("I4") || HasFeature(user, "TCP4") || HasFeature(user, "UDP4")) { // note: real address of connection
		if (IsIP4(conn->AddrIP()))
			user.mInf["I4"] = conn->AddrIP();
	}

	user.mState = eST_LOGIN; // note: from here hub checks nick, bans, limits and password as for nmdc user
	conn->SetLSFlag(eLS_KEYOK);
	Feed(conn, "$Supports NoHello NoGetINFO BotList HubTopic UserIP2 ");

	if (conn->ok)
		Feed(conn, "$ValidateNick " + user.mNick);

	if (!conn->ok || (user.mState == eST_VERIFY)) // note: closed, or hub asked password with $GetPass
		return 0;

	ContinueLogin(user);
	return 0;
}

int cADCProto::OnPas(sUser &user, const vector<string> &tok)
{
	cConnDC *conn = user.mConn;

	if (!conn->mRegInfo) {
		Fail(conn, 23, _("Wrong password"), eCR_PASSWORD);
		return -1;
	}

	if (conn->mRegInfo->mPWCrypt != cRegUserInfo::eCRYPT_NONE) { // note: adc sends hash of password and random data, hub needs plain password to check it
		Fail(conn, 23, _("Your password is stored encrypted on this hub, ADC login needs a plain password, please ask hub owner"), eCR_PASSWORD);
		return -1;
	}

	string hash;
	const bool good = ((tok.size() >= 2) && Tiger(conn->mRegInfo->mPasswd + user.mSalt, hash) && (Base32Encode(hash) == tok[1]));
	user.mSalt.clear();
	user.mState = eST_LOGIN;

	if (good) {
		Feed(conn, "$MyPass " + conn->mRegInfo->mPasswd);
	} else { // note: hub does same as for wrong nmdc password, temporary ban and report
		string wrong(12, '\0');
		gcry_randomize(&wrong[0], wrong.size(), GCRY_STRONG_RANDOM);
		wrong = Base32Encode(wrong);

		if (wrong == conn->mRegInfo->mPasswd)
			wrong.append("X");

		Feed(conn, "$MyPass " + wrong);
	}

	if (!conn->ok || !conn->GetLSFlag(eLS_PASSWD))
		return 0;

	ContinueLogin(user);
	return 0;
}

void cADCProto::ContinueLogin(sUser &user)
{
	cConnDC *conn = user.mConn;
	Feed(conn, "$Version 1,0091");

	if (conn->ok)
		Feed(conn, "$GetNickList");

	if (conn->ok)
		Feed(conn, BuildMyINFO(user)); // note: hub checks tag, share and limits, then adds user to list and sends user list

	if (!conn->ok || !conn->mpUser || !conn->mpUser->mInList)
		return;

	user.mState = eST_NORMAL;
	conn->ClearTimeOut(eTO_LOGIN);
	Send(conn, BuildInf(user)); // note: own info comes last in user list

	if (conn->Log(2))
		conn->LogStream() << "ADC login done: " << user.mNick << " SID " << user.mSID << " class " << conn->mpUser->mClass << endl;
}

int cADCProto::OnNormal(sUser &user, const vector<string> &tok, const string &line)
{
	cConnDC *conn = user.mConn;

	if (!conn->mpUser)
		return -1;

	const char type = tok[0][0];
	const string cmd(tok[0].substr(1));

	switch (type) {
		case 'B': // broadcast
		{
			if ((tok.size() < 2) || (tok[1] != user.mSID))
				return 0;

			if (cmd == "INF")
				return OnInfUpdate(user, tok);

			if (cmd == "MSG") { // main chat goes through hub, with commands, scripts and flood checks
				if (tok.size() < 3)
					return 0;

				string text(NmdcEscape(Unescape(tok[2])));

				for (size_t pos = 3; pos < tok.size(); pos++) {
					if (tok[pos] == "ME1")
						text = "/me " + text;
				}

				Feed(conn, "<" + user.mNick + "> " + text);
				return 0;
			}

			if (cmd == "SCH") {
				if (Allowed(user, eUR_SEARCH, ePF_SEARCH, line))
					SendToADC(line);

				return 0;
			}

			if (Allowed(user, 0, ePF_UNKNOWN, line))
				SendToADC(line);

			return 0;
		}

		case 'D': // direct
		case 'E': // echo, also to sender
		{
			if ((tok.size() < 3) || (tok[1] != user.mSID))
				return 0;

			if (cmd == "MSG") { // private message goes through hub, target can be nmdc user or bot
				if (tok.size() < 4)
					return 0;

				const string to(NickOfSID(tok[2])); // note: chat room or bot is target itself

				if (to.empty())
					return 0;

				Feed(conn, "$To: " + to + " From: " + user.mNick + " $<" + user.mNick + "> " + NmdcEscape(Unescape(tok[3])));

				if ((type == 'E') && conn->ok) // note: adc client shows own message from echo
					Send(conn, line);

				return 0;
			}

			const auto it = mBySID.find(tok[2]); // note: other commands only between adc users

			if (it == mBySID.end())
				return 0;

			const auto other = mUsers.find(it->second);

			if ((other == mUsers.end()) || (other->second.mState != eST_NORMAL))
				return 0;

			if (cmd == "CTM") {
				if (!Allowed(user, eUR_CTM, ePF_CTM, line))
					return 0;
			} else if (cmd == "RCM") {
				if (!Allowed(user, eUR_CTM, ePF_RCTM, line))
					return 0;
			} else if (cmd == "RES") {
				if (!Allowed(user, 0, ePF_SR, line))
					return 0;
			} else if (!Allowed(user, 0, ePF_UNKNOWN, line)) {
				return 0;
			}

			Send(other->first, line);

			if ((type == 'E') && (other->first != conn))
				Send(conn, line);

			return 0;
		}

		case 'F': // feature broadcast, to adc users with or without listed features
		{
			if ((tok.size() < 3) || (tok[1] != user.mSID))
				return 0;

			if (!Allowed(user, ((cmd == "SCH") ? eUR_SEARCH : 0), ((cmd == "SCH") ? ePF_SEARCH : ePF_UNKNOWN), line))
				return 0;

			const string &feat = tok[2];

			if (feat.size() % 5)
				return 0;

			for (auto &it: mUsers) {
				if (it.second.mState != eST_NORMAL)
					continue;

				bool match = true;

				for (size_t pos = 0; match && ((pos + 5) <= feat.size()); pos += 5) {
					const bool has = HasFeature(it.second, feat.substr(pos + 1, 4));

					if (((feat[pos] == '+') && !has) || ((feat[pos] == '-') && has))
						match = false;
				}

				if (match)
					Send(it.first, line);
			}

			return 0;
		}

		default: // note: hub messages like HSUP and client or udp messages are ignored
			return 0;
	}
}

int cADCProto::OnInfUpdate(sUser &user, const vector<string> &tok)
{
	string out("BINF ");
	out.append(user.mSID);
	bool changed = false;

	for (size_t pos = 2; pos < tok.size(); pos++) {
		if (tok[pos].size() < 2)
			continue;

		const string code = tok[pos].substr(0, 2);
		string val = tok[pos].substr(2);

		if ((code == "ID") || (code == "PD") || (code == "CT") || (code == "NI")) // note: these can not change after login
			continue;

		if ((code == "I4") && val.size() && IsIP4(user.mConn->AddrIP()))
			val = user.mConn->AddrIP();

		if (val.empty())
			user.mInf.erase(code);
		else
			user.mInf[code] = val;

		out.append(1, ' ');
		out.append(code);
		out.append(val);
		changed = true;
	}

	if (!changed)
		return 0;

	SendToADC(out); // note: adc users get change at once, nmdc users get $MyINFO from hub with its delay and checks
	Feed(user.mConn, BuildMyINFO(user));
	return 0;
}

/*
	messages from hub to adc client
*/

int cADCProto::FromHub(cConnDC *conn, const string &data, bool flush)
{
	auto it = mUsers.find(conn);

	if (it == mUsers.end())
		return 0;

	size_t start = 0;
	const bool batch = mBatch;
	mBatch = true;

	while (start < data.size()) {
		size_t end = data.find('|', start);

		if (end == data.npos)
			end = data.size();

		Translate(it->second, data.substr(start, end - start));
		start = end + 1;

		if (!conn->ok)
			break;
	}

	mBatch = batch;

	if (data.empty() || (data == "|")) // note: hub ping, adc keep alive is empty line
		conn->SendRaw("", flush);
	else if (flush && conn->ok) // note: only sends what is waiting
		conn->SendRaw("", true, false);

	return 0;
}

void cADCProto::Translate(sUser &user, const string &msg)
{
	cConnDC *conn = user.mConn;

	if (msg.empty())
		return;

	const bool normal = (user.mState == eST_NORMAL);

	if (msg[0] == '<') { // main chat
		const size_t end = msg.find("> ");
		const string nick((end != msg.npos) ? msg.substr(1, end - 1) : "");
		string text((end != msg.npos) ? NmdcUnescape(msg.substr(end + 2)) : NmdcUnescape(msg));
		const string sid(normal ? SIDOfNick(nick, true) : "");

		if (sid.empty() || mS->mRobotList.ContainsNick(nick)) // note: hub message, reason if hub closes connection next
			user.mLastMsg = text;

		if (sid.empty()) { // note: before user list client does not know senders
			Send(conn, "IMSG " + Escape(NmdcUnescape(msg)));
			return;
		}

		if (text.compare(0, 4, "/me ") == 0)
			Send(conn, "BMSG " + sid + ' ' + Escape(text.substr(4)) + " ME1");
		else
			Send(conn, "BMSG " + sid + ' ' + Escape(text));

		return;
	}

	if (msg[0] != '$') { // note: other text, for example from script
		Send(conn, "IMSG " + Escape(NmdcUnescape(msg)));
		return;
	}

	if (msg.compare(0, 5, "$To: ") == 0) { // private message: $To: me From: from $<sender> text
		const size_t from_pos = msg.find(" From: ");
		const size_t sender_pos = msg.find(" $<", (from_pos != msg.npos) ? from_pos : 0);

		if ((from_pos == msg.npos) || (sender_pos == msg.npos))
			return;

		const string from(msg.substr(from_pos + 7, sender_pos - from_pos - 7));
		const size_t text_pos = msg.find("> ", sender_pos);
		const string sender((text_pos != msg.npos) ? msg.substr(sender_pos + 3, text_pos - sender_pos - 3) : from);
		const string text((text_pos != msg.npos) ? NmdcUnescape(msg.substr(text_pos + 2)) : "");
		const string room(normal ? SIDOfNick(from, true) : "");

		if (room.empty()) {
			Send(conn, "IMSG " + Escape("<" + from + "> " + text));
			return;
		}

		string src(SIDOfNick(sender, true));

		if (src.empty())
			src = room;

		Send(conn, "DMSG " + src + ' ' + user.mSID + ' ' + Escape(text) + " PM" + room);
		return;
	}

	if (msg.compare(0, 7, "$MCTo: ") == 0) { // main chat to one user: $MCTo: me $sender text
		const size_t pos = msg.find(" $", 7);

		if (pos == msg.npos)
			return;

		const size_t end = msg.find(' ', pos + 2);
		const string sender(msg.substr(pos + 2, ((end != msg.npos) ? end : msg.size()) - pos - 2));
		const string text((end != msg.npos) ? NmdcUnescape(msg.substr(end + 1)) : "");
		const string sid(normal ? SIDOfNick(sender, true) : "");

		if (sid.empty())
			Send(conn, "IMSG " + Escape("<" + sender + "> " + text));
		else
			Send(conn, "BMSG " + sid + ' ' + Escape(text));

		return;
	}

	if (msg.compare(0, 13, "$MyINFO $ALL ") == 0) {
		TranslateMyINFO(user, msg);
		return;
	}

	if (msg.compare(0, 6, "$Quit ") == 0) {
		const string nick(msg.substr(6));

		if (nick == user.mNick)
			return;

		const string sid(SIDOfNick(nick, false));

		if (sid.size())
			Send(conn, "IQUI " + sid);

		return;
	}

	const bool ops = (msg.compare(0, 8, "$OpList ") == 0);

	if (ops || (msg.compare(0, 9, "$BotList ") == 0)) { // note: user type changed
		const string list(msg.substr(ops ? 8 : 9));
		size_t start = 0;

		while (start < list.size()) {
			size_t end = list.find("$$", start);

			if (end == list.npos)
				end = list.size();

			const string nick(list.substr(start, end - start));
			const bool op = (mS->mOpList.ContainsNick(nick) || (nick == mS->mC.opchat_name)); // note: bots with operator class stay operator, see UserType
			const string sid((nick.size() && (ops || !op)) ? SIDOfNick(nick, true) : ""); // note: other bots stay bots

			if (sid.size() && (normal || (nick != user.mNick))) // note: own info must come last and complete at login, it already has ct
				Send(conn, "BINF " + sid + " CT" + (ops ? "4" : "1"));

			start = end + 2;
		}

		return;
	}

	if (msg.compare(0, 8, "$UserIP ") == 0) { // note: only for users allowed to see addresses
		const string list(msg.substr(8));
		size_t start = 0;

		while (start < list.size()) {
			size_t end = list.find("$$", start);

			if (end == list.npos)
				end = list.size();

			const string item(list.substr(start, end - start));
			const size_t space = item.find(' ');

			if (space != item.npos) {
				const string nick(item.substr(0, space)), addr(item.substr(space + 1));
				const string sid(UserOfNick(nick) ? "" : SIDOfNick(nick, true)); // note: adc users have real address in own info

				if (sid.size() && IsIP4(addr))
					Send(conn, "BINF " + sid + " I4" + addr);
			}

			start = end + 2;
		}

		return;
	}

	if (msg.compare(0, 9, "$HubName ") == 0) {
		Send(conn, "IINF NI" + Escape(NmdcUnescape(msg.substr(9))));
		return;
	}

	if (msg.compare(0, 10, "$HubTopic ") == 0) {
		Send(conn, "IINF DE" + Escape(NmdcUnescape(msg.substr(10))));
		return;
	}

	if (msg == "$GetPass") { // note: registered user, adc client answers with hash of password and these random bytes
		user.mSalt.assign(24, '\0');
		gcry_randomize(&user.mSalt[0], user.mSalt.size(), GCRY_STRONG_RANDOM);
		user.mState = eST_VERIFY;
		Send(conn, "IGPA " + Base32Encode(user.mSalt));
		return;
	}

	if (msg == "$BadPass") {
		Status(conn, 2, 23, _("Wrong password"));
		return;
	}

	if (msg.compare(0, 15, "$ValidateDenide") == 0) {
		Status(conn, 2, 22, _("Nick is taken or not allowed"));
		return;
	}

	if (msg == "$HubIsFull") {
		Status(conn, 2, 11, _("Hub is full"));
		return;
	}

	if (msg.compare(0, 11, "$ForceMove ") == 0) {
		Send(conn, "IQUI " + user.mSID + " RD" + Escape(msg.substr(11)));
		return;
	}

	if (msg.compare(0, 13, "$UserCommand ") == 0) { // right click menu
		if (user.mUserCmd) {
			const string cmd(UserCommand(msg.substr(13)));

			if (cmd.size())
				Send(conn, cmd);
		} else if (conn->Log(3)) {
			conn->LogStream() << "ADC client does not support user commands" << endl;
		}

		return;
	}

	// note: $Supports, $Hello, $LogedIn, $Lock, $NickRule, $Search, $SR, $ConnectToMe and other nmdc only commands are dropped
}

void cADCProto::TranslateMyINFO(sUser &user, const string &msg)
{
	const size_t nick_end = msg.find(' ', 13);

	if (nick_end == msg.npos)
		return;

	const string nick(msg.substr(13, nick_end - 13));

	if (nick == user.mNick) // note: own info is sent by us, last in user list
		return;

	sUser *adc = UserOfNick(nick);

	if (adc) { // note: other adc user, send its full adc info
		Send(user.mConn, BuildInf(*adc));
		return;
	}

	const string sid(SIDOfNick(nick, true));

	if (sid.empty())
		return;

	vector<string> part; // note: desc, mode, speed, mail, share
	size_t start = nick_end + 1;

	while (start <= msg.size()) {
		size_t end = msg.find('$', start);

		if (end == msg.npos)
			end = msg.size();

		part.push_back(msg.substr(start, end - start));
		start = end + 1;
	}

	while (part.size() < 5)
		part.push_back("");

	string desc(NmdcUnescape(part[0])), inf, hash;
	Tiger("verlihub-nmdc-user " + nick, hash); // note: nmdc users have no cid, made from nick
	inf = "BINF " + sid + " ID" + Base32Encode(hash) + " NI" + Escape(nick);
	const size_t tag_start = desc.rfind('<');

	if ((tag_start != desc.npos) && (desc.size() > tag_start) && (desc[desc.size() - 1] == '>')) { // tag: <client V:x,M:A,H:1/2/3,S:4>
		const string tag(desc.substr(tag_start + 1, desc.size() - tag_start - 2));
		desc.erase(tag_start);
		const size_t space = tag.find(' ');
		string client((space != tag.npos) ? tag.substr(0, space) : tag), version;
		istringstream is((space != tag.npos) ? tag.substr(space + 1) : "");
		string item;

		while (getline(is, item, ',')) {
			if (item.compare(0, 2, "V:") == 0) {
				version = item.substr(2);
			} else if (item.compare(0, 2, "S:") == 0) {
				inf.append(" SL" + Escape(item.substr(2)));
			} else if (item.compare(0, 2, "H:") == 0) {
				istringstream hs(item.substr(2));
				string hn, hr, ho;
				getline(hs, hn, '/');
				getline(hs, hr, '/');
				getline(hs, ho, '/');

				if (hn.size())
					inf.append(" HN" + Escape(hn));

				if (hr.size())
					inf.append(" HR" + Escape(hr));

				if (ho.size())
					inf.append(" HO" + Escape(ho));
			}
		}

		inf.append(" VE" + Escape(client + (version.size() ? (" " + version) : "")));
	}

	if (desc.size())
		inf.append(" DE" + Escape(desc));

	const string mail(NmdcUnescape(part[3]));

	if (mail.size())
		inf.append(" EM" + Escape(mail));

	if (part[4].size() && (part[4].find_first_not_of("0123456789") == part[4].npos))
		inf.append(" SS" + part[4]);

	const string type(UserType(nick));

	if (type.size())
		inf.append(" CT" + type);

	Send(user.mConn, inf);
}

	}; // namespace nProtocol
}; // namespace nVerliHub
