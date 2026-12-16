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

#ifndef NPROTOCOLCADCPROTO_H
#define NPROTOCOLCADCPROTO_H

#include "cprotocol.h"
#include <string>
#include <map>
#include <vector>

using namespace std;

namespace nVerliHub {
	namespace nSocket {
		class cAsyncConn;
		class cConnDC;
		class cServerDC;
	};

	namespace nProtocol {

/*
	adc message, one line without the new line at end, the protocol handler splits it itself
*/

class cMessageADC : public cMessageParser
{
	public:
		cMessageADC();
		int Parse() override;
		bool SplitChunks() override;
};

/*
	adc and adcs hub protocol on its own port

	adc users are normal hub users: login, chat, private messages and user information go through nmdc protocol handler
	as translated nmdc messages, so bans, limits, commands, scripts and flood checks work for them, and they share user list with nmdc users
	everything hub sends to adc user is translated from nmdc to adc at the connection
	searches, search results and connection requests between adc users are routed in adc, nmdc users dont get them
*/

class cADCProto : public cProtocol
{
	public:
		cADCProto(nSocket::cServerDC *serv);
		virtual ~cADCProto();

		int TreatMsg(cMessageParser *msg, nSocket::cAsyncConn *conn) override;
		cMessageParser *CreateParser() override;
		void DeleteParser(cMessageParser *parser) override;

		// called by server when adc connection is started, after tls detection and handshake
		int OnNewConn(nSocket::cConnDC *conn);

		// called when connection is deleted, after user was removed from user list
		void OnClose(nSocket::cConnDC *conn);

		// hub closes connection, adc client is told why so it does not reconnect at once
		void OnHubClose(nSocket::cConnDC *conn, int reason, const string &redirect);

		// nmdc data that hub sends to adc user, one or more messages separated by pipe
		int FromHub(nSocket::cConnDC *conn, const string &data, bool flush);

		// closing with a status message
		void Fail(nSocket::cConnDC *conn, unsigned int code, const string &msg, int reason, const string &extra = "");

		// adc users in normal state
		unsigned int UserCount() const;

		// adc helpers
		static string Escape(const string &str);
		static string Unescape(const string &str);
		static string Base32Encode(const string &data);
		static bool Base32Decode(const string &str, string &data);
		static bool Tiger(const string &data, string &hash); // note: 24 bytes
		static bool InitHash();

		// nmdc text escaping of dollar and pipe
		static string NmdcEscape(const string &str);
		static string NmdcUnescape(const string &str);

		// right click command: part of $UserCommand after its name to adc ICMD, empty when it can not be translated
		static string UserCommand(const string &data);

	private:
		enum tState {
			eST_PROTOCOL, // waiting for HSUP
			eST_IDENTIFY, // waiting for BINF
			eST_LOGIN, // nmdc login in progress
			eST_VERIFY, // waiting for HPAS
			eST_NORMAL
		};

		struct sUser {
			nSocket::cConnDC *mConn = nullptr;
			tState mState = eST_PROTOCOL;
			string mSID; // note: 4 base32 characters
			string mCID;
			string mNick;
			string mSalt; // note: raw bytes of IGPA
			map<string, string> mInf; // note: field code and escaped value, without CT
			string mLastMsg; // note: last hub message, used as reason when hub closes connection
			bool mFailed = false; // note: fatal status was sent
			bool mNoTigr = false; // note: client did not announce tigr, it can read hub info but not log in
			bool mUserCmd = false; // note: client announced user commands, only then it gets them
		};

		int OnSup(sUser &user, const vector<string> &tok);
		int OnLoginInf(sUser &user, const vector<string> &tok);
		int OnPas(sUser &user, const vector<string> &tok);
		int OnNormal(sUser &user, const vector<string> &tok, const string &line);
		int OnInfUpdate(sUser &user, const vector<string> &tok);
		void ContinueLogin(sUser &user);

		// give nmdc message to nmdc protocol handler as if user sent it
		void Feed(nSocket::cConnDC *conn, const string &data);

		// one nmdc message from hub to adc user
		void Translate(sUser &user, const string &msg);
		void TranslateMyINFO(sUser &user, const string &msg);

		void Send(nSocket::cConnDC *conn, const string &line);
		void SendToADC(const string &line, const nSocket::cConnDC *except = nullptr);
		void Status(nSocket::cConnDC *conn, unsigned int sev, unsigned int code, const string &msg, const string &extra = "");

		string NewSID();
		string SIDOfNick(const string &nick, bool create);
		string NickOfSID(const string &sid);
		sUser *UserOfNick(const string &nick);
		string UserType(const string &nick);
		string BuildInf(const sUser &user);
		string BuildMyINFO(const sUser &user);
		bool HasFeature(const sUser &user, const string &feat) const;
		bool IsIP4(const string &addr) const;
		bool Allowed(sUser &user, unsigned int right, int flood, const string &line);

		nSocket::cServerDC *mS;
		map<nSocket::cConnDC*, sUser> mUsers;
		map<string, nSocket::cConnDC*> mBySID; // note: adc users that got sid
		map<string, string> mNickSID; // note: sid of nmdc users and bots, kept for nick while hub runs
		map<string, string> mSIDNick;
		bool mBatch = false; // note: translating hub output, sending is flushed at end
};

	}; // namespace nProtocol
}; // namespace nVerliHub

#endif
