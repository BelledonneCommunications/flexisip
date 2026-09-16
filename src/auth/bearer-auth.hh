/*
    Flexisip, a flexible SIP proxy server with media capabilities.
    Copyright (C) 2010-2025 Belledonne Communications SARL, All rights reserved.

    This program is free software: you can redistribute it and/or modify
    it under the terms of the GNU Affero General Public License as
    published by the Free Software Foundation, either version 3 of the
    License, or (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
    GNU Affero General Public License for more details.

    You should have received a copy of the GNU Affero General Public License
    along with this program. If not, see <http://www.gnu.org/licenses/>.
*/

#pragma once

#include <chrono>
#include <functional>
#include <list>
#include <string>
#include <unordered_map>

#include <openssl/asn1.h>

#include "auth/auth-scheme.hh"
#include "bearer-param.hh"
#include "flexisip/sofia-wrapper/auth-status.hh"
#include "flexisip/sofia-wrapper/su-root.hh"
#include "flexisip/utils/http-url.hh"
#include "flexisip/utils/stl-backports.hh"
#include "utils/transport/http/http1-client.hh"

namespace flexisip::bearer {

/**
 * Class that implements the bearer scheme.
 **/
class BearerAuth : public AuthScheme {
public:
	struct KeyInfo {
		std::string key;
		std::string algo;
		// Use seconds resolution: the nanosecond-resolution system_clock::time_point overflows past year 2262, which
		// some long-lived (test) certificates exceed.
		std::chrono::sys_seconds notAfter{};
	};

	BearerAuth(const std::shared_ptr<sofiasip::SuRoot>& root, const Params& params, const RefreshDelays& refresh);

	/**
	 * The destructor handle all remaining token and the requests associated
	 */
	~BearerAuth() override;

	std::string schemeType() const override;
	void challenge(AuthStatus& as, const auth_challenger_t* ach) override;
	/**
	 * Check a credentials and returns:
	 * - Inapplicable if the credential is not for us
	 * - Done if the process and the callback were executed synchronously
	 * - Pending if the process and the callback will be executed asynchronously
	 */
	State check(const msg_auth_t* credentials, std::function<void(ChallengeResult&&)>&& onResult) override;
	void notifyPubKeyRequest();

private:
	void processPendingTokens();
	void startPendingTokensTimer();

	/**
	 * Class that downloads keys and cache them.
	 **/
	class KeyStore {
	public:
		enum class KeyCache { Required, Pending, Done };
		KeyStore(const std::shared_ptr<sofiasip::SuRoot>& root,
		         const Params& params,
		         const RefreshDelays& refresh,
		         std::function<void()>&& refreshCallback);
		void askForJWKS();
		KeyInfo getPubKey(const std::string& kid) const;

	private:
		void onWellKnownResponse(std::string_view response);
		void askForWellKnown();
		void onJWKSResponse(std::string_view response);
		void updateKeys(const std::unordered_map<std::string, KeyInfo>& pubKeys);
		void checkKeysValidity();

		KeyCache mKeyCacheUpdate{KeyCache::Required};
		PubKeyType mKeyType;
		std::unordered_map<std::string, KeyInfo> mPubKeys;
		HttpUrl mIssuer;
		std::string mWellKnownUrl;
		std::string mKeyPath;
		Http1Client mHttpClient;
		sofiasip::Timer mWellKnownRefreshTimer;
		sofiasip::Timer mJWKSRefreshTimer;
		std::chrono::milliseconds mWellKnownRetryDelay;
		std::function<void()> mProcessPendingTokens;
	};
	struct PendingToken {
		std::string token;
		std::string kid;
		ChallengeResult result;
		stl_backports::move_only_function<void(ChallengeResult&&)> callback;
	};

	Params mParams;
	std::list<PendingToken> mPendingTokens;
	// Ensure a result status is done in 30s maximum even if Authz server is unresponding.
	std::chrono::milliseconds mMaxPendingDuration{30000};
	sofiasip::Timer mPendingTokensTimer;
	KeyStore mKeyStore;
};
} // namespace flexisip::bearer
