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

#include "bearer-auth.hh"

#include <algorithm>

// Must be included first while cpp-jwt uses it.
#include "lib/nlohmann-json/json.hpp"

#include <jwt/jwt.hpp>
#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include "exceptions/bad-configuration.hh"
#include "flexisip/logmanager.hh"
#include "flexisip/utils/http-url.hh"
#include "utils/openssl/wrappers.hh"

using namespace std;
using namespace std::string_literals;
using namespace std::string_view_literals;

namespace flexisip::bearer {

namespace {

constexpr auto kOpenIDConnect = "OpenIDConnect";
constexpr auto kSchemeType = "Bearer";

namespace claim {
constexpr auto kIssuer = "iss"sv;
constexpr auto kSubject = "sub"sv;
constexpr auto kAudience = "aud"sv;
constexpr auto kExpirationTime = "exp"sv;
constexpr auto kScope = "scope"sv;
} // namespace claim

// nlohmann lib only supports 'std::string's as keys in version before 3.11.0
// this wrapper forces the use of a string as a key id
class JsonWrapper {
public:
	explicit JsonWrapper(const nlohmann::json& jsonData) : mJsonData(jsonData) {}
	auto has(const string& keyId) const {
		return mJsonData.contains(keyId);
	}
	auto hasString(const string& keyId) const {
		return has(keyId) && mJsonData[keyId].is_string();
	};
	auto hasString(string_view keyId) const {
		return hasString(string(keyId));
	};
	auto hasArray(const string& keyId) const {
		return has(keyId) && mJsonData[keyId].is_array();
	};
	auto hasArray(string_view keyId) const {
		return hasArray(string(keyId));
	};

	// the following functions may throw
	auto getArray(const string& keyId) const {
		vector<JsonWrapper> jsonVector;
		for (const auto& value : mJsonData[keyId])
			jsonVector.emplace_back(value);
		return jsonVector;
	}
	auto getArray(string_view keyId) const {
		return getArray(string(keyId));
	}

	auto operator[](const string& keyId) const {
		return mJsonData[keyId];
	};
	auto operator[](string_view keyId) const {
		return mJsonData[string(keyId)];
	};

private:
	nlohmann::json mJsonData;
};

string readToken(const msg_param_t* param) {
	if (param == nullptr) return string{};
	// token is the 1st param (RFC 6750-2.1)
	return string{*param};
}

string readKeyId(jwt::jwt_header& header) {
	constexpr auto keyId = "kid"sv;
	if (!header.has_header(keyId)) return {};

	const auto headerData = JsonWrapper(header.create_json_obj());
	return headerData[keyId];
}

bool acceptIssuer(const HttpUrl& issuer, const HttpUrl& authzServer) {
	// fragments are fobidden
	if (!issuer.getFragment().empty()) return false;

	return authzServer == issuer;
}

bool acceptSubjet(string_view subject) {
	constexpr size_t maxSubjectSize = 255;
	if (subject.size() > maxSubjectSize) return false;
	return true;
}

bool acceptAudience(const vector<nlohmann::json>& audience, string_view expected) {
	return std::any_of(audience.cbegin(), audience.cend(), [&expected](const nlohmann::json& aud) {
		return aud.is_string() && aud.get<string>() == expected;
	});
}

void verifySignature(string_view token,
                     const BearerAuth::KeyInfo& pubKey,
                     RequestSipEvent::AuthResult::ChallengeResult& result) {
	// check validity (token expiration, signature)
	// validate_iat verifies the presence of claim, not its value
	try {
		std::ignore = jwt::decode(token, jwt::params::algorithms({pubKey.algo}), jwt::params::verify(true),
		                          jwt::params::secret(pubKey.key), jwt::params::validate_iat(true));

		// result is valid if decoding did not throw
		result.accept();
	} catch (const std::exception& e) {
		LOGI_CTX(kOpenIDConnect) << "Bearer authentication rejected: " << e.what();
	}
}

// KeyStore
constexpr auto kDefaultKid = "default";
constexpr auto kRS256 = "RS256";

std::pair<string, std::chrono::sys_seconds> extractKey(string_view certificate) {
	BIOUniquePtr certbio{BIO_new_mem_buf(certificate.data(), static_cast<int>(certificate.size()))};
	X509UniquePtr x509Cert{PEM_read_bio_X509(certbio.get(), nullptr, nullptr, nullptr)};
	if (!x509Cert) {
		LOGW_CTX(kOpenIDConnect) << "Error loading X509 certificate into memory";
		return {};
	}

	const auto* notAfter = X509_get0_notAfter(x509Cert.get());
	if (!notAfter) {
		LOGW_CTX(kOpenIDConnect) << "No certificate validity found";
		return {};
	}
	tm notAfterTm{};
	if (!ASN1_TIME_to_tm(notAfter, &notAfterTm)) {
		LOGW_CTX(kOpenIDConnect) << "Failed to parse certificate validity";
		return {};
	}
	auto* pkey = X509_get0_pubkey(x509Cert.get()); // get pointer, no allocation
	if (!pkey) {
		LOGW_CTX(kOpenIDConnect) << "Failed to get public key from certificate";
		return {};
	}

	BIOUniquePtr outbio{BIO_new(BIO_s_mem())};
	if (!PEM_write_bio_PUBKEY(outbio.get(), pkey)) {
		LOGE_CTX(kOpenIDConnect) << "Error writing public key data in PEM format";
	}

	char* buf{};
	const auto size = BIO_get_mem_data(outbio.get(), &buf);
	return {{buf, static_cast<size_t>(size)}, std::chrono::sys_seconds{std::chrono::seconds{timegm(&notAfterTm)}}};
}

bool isKeyValid(const std::chrono::sys_seconds& notAfter) {
	return notAfter > std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());
}

unordered_map<string, BearerAuth::KeyInfo> parseJWKSResponse(string_view response) {
	// RFC 7517
	const auto payload = JsonWrapper(nlohmann::json::parse(response));
	constexpr auto keys = "keys"sv;
	if (!payload.hasArray(keys)) {
		LOGW_CTX(kOpenIDConnect) << "Failed to parse the JWKS authority server response";
		return {};
	}

	LOGD_CTX(kOpenIDConnect) << "A JWKS response has been received from the authority server";

	unordered_map<string, BearerAuth::KeyInfo> pubKeys{};

	constexpr auto use = "use"sv;
	constexpr auto alg = "alg"sv;
	constexpr auto kid = "kid"sv;
	constexpr auto x5c = "x5c"sv;

	for (const auto& k : payload.getArray(keys)) {
		if (k.hasString(use) && (k[use] == "sig") && k.hasString(alg) && k.hasString(kid)) {
			string keyId = k[kid];
			string cert = k.hasArray(x5c) ? k[x5c][0] : "";
			const auto pemCert = "-----BEGIN CERTIFICATE-----\n"s + cert + "\n-----END CERTIFICATE-----";
			auto [publicKey, notAfter] = extractKey(pemCert);
			if (publicKey.empty()) LOGI_CTX(kOpenIDConnect) << "Rejected certificate, kid=\"" << keyId << "\"";
			else if (!isKeyValid(notAfter)) LOGI_CTX(kOpenIDConnect) << "Expired certificate, kid=\"" << keyId << "\"";
			else {
				pubKeys[keyId] = {.key = publicKey, .algo = k[alg], .notAfter = notAfter};
				LOGI_CTX(kOpenIDConnect) << "Valid certificate, kid=\"" << keyId << "\"";
			}
		}
	}
	return pubKeys;
}

} // namespace

BearerAuth::BearerAuth(const shared_ptr<sofiasip::SuRoot>& root, const Params& params, const RefreshDelays& refresh)
    : mParams(params), mPendingTokensTimer(root, mMaxPendingDuration),
      mKeyStore(root, params, refresh, [this] { processPendingTokens(); }) {}

BearerAuth::~BearerAuth() {
	for (auto& pendingToken : mPendingTokens) {
		pendingToken.result.abort();
		pendingToken.callback(std::move(pendingToken.result));
	}
}

string BearerAuth::schemeType() const {
	return kSchemeType;
}

void BearerAuth::challenge(AuthStatus& as, const auth_challenger_t* ach) {
	auto* s_as = as.getPtr();

	// select one according to request?
	string scope{};
	if (!mParams.scope.empty()) {
		scope = ", scope=\"" + *mParams.scope.cbegin();
		for (auto it = (++mParams.scope.cbegin()); it != mParams.scope.cend(); ++it) {
			scope += " "s + *it;
		}
		scope += "\"";
	}
	auto* response_msg =
	    msg_header_format(s_as->as_home, ach->ach_header,
	                      "%s"
	                      " authz_server=\"%s\","
	                      " realm=\"%s\"%s",
	                      kSchemeType, mParams.issuer.str().c_str(), mParams.realm.c_str(), scope.c_str());
	as.response(response_msg);
}

AuthScheme::State BearerAuth::check(const msg_auth_t* credentials, std::function<void(ChallengeResult&&)>&& onResult) {
	const auto* authParam = credentials->au_params;
	auto resState = State::Inapplicable;
	const auto token = readToken(authParam);

	ChallengeResult result{RequestSipEvent::AuthResult::Type::Bearer};
	try {
		// decode a first time to read parameters
		auto dec = jwt::decode(token, jwt::params::algorithms({""}), jwt::params::verify(false));
		const auto& payload = dec.payload();
		const auto payloadValues = JsonWrapper(payload.create_json_obj());

		const auto checkMandatoryClaim = [&payload, &payloadValues](string_view claim) -> nlohmann::json {
			if (!payload.has_claim(claim)) throw runtime_error(string(claim) + " claim is missing");
			return payloadValues[claim];
		};

		const auto issuer = HttpUrl(checkMandatoryClaim(claim::kIssuer).get<string>());
		if (!acceptIssuer(issuer, mParams.issuer)) {
			LOGD_CTX(kOpenIDConnect) << "Unexpected issuer '" << issuer.str() << "': stop bearer authentication";
			return resState;
		}
		// issuer is the one expected, the authorization message is for us
		resState = AuthScheme::State::Done;

		const auto subject = checkMandatoryClaim(claim::kSubject).get<string>();
		if (!acceptSubjet(subject)) throw runtime_error("invalid subject");

		const auto audience = checkMandatoryClaim(claim::kAudience);
		if (!acceptAudience(audience.is_array() ? audience.get<vector<nlohmann::json>>() : vector{audience},
		                    mParams.audience))
			throw runtime_error("invalid audience");

		checkMandatoryClaim(claim::kExpirationTime); // ensure claim is present, value is checked later

		const auto identity = checkMandatoryClaim(mParams.idClaimer).get<string>();
		result.setIdentity(SipUri(identity));

		if (payload.has_claim(claim::kScope)) {
			// todo: check scope value
		}

		auto kid = readKeyId(dec.header());
		if (kid.empty()) throw runtime_error("kid is missing");

		const auto PubKey = mKeyStore.getPubKey(kid);
		if (PubKey.key.empty()) {
			mPendingTokens.push_back({.token = token, .kid = kid, .result = result, .callback = std::move(onResult)});
			mKeyStore.askForJWKS();
			startPendingTokensTimer();
			return AuthScheme::State::Pending;
		}
		verifySignature(token, PubKey, result);
		onResult(std::move(result));
	} catch (const sofiasip::InvalidUrlError& e) {
		LOGI_CTX(kOpenIDConnect) << "Bearer authentication rejected - Invalid SIP URI (" << e.getUrl()
		                         << "): " << e.getReason();
	} catch (const std::exception& e) {
		LOGI_CTX(kOpenIDConnect) << "Bearer authentication rejected: " << e.what();
	}
	return resState;
}

void BearerAuth::processPendingTokens() {
	mPendingTokensTimer.stop();

	for (auto pendingToken = mPendingTokens.begin(); pendingToken != mPendingTokens.end();) {
		const auto pubKey = mKeyStore.getPubKey(pendingToken->kid);
		if (pubKey.key.empty()) {
			LOGI_CTX(kOpenIDConnect) << "Bearer authentication rejected: unknown kid";
		} else {
			verifySignature(pendingToken->token, pubKey, pendingToken->result);
		}
		pendingToken->callback(std::move(pendingToken->result));
		pendingToken = mPendingTokens.erase(pendingToken);
	}
}

void BearerAuth::startPendingTokensTimer() {
	// start Timer if not already done, to ensure waiting requests will be answered
	mPendingTokensTimer.setIfIdle([this] {
		for (auto& pendingToken : mPendingTokens) {
			LOGI_CTX(kOpenIDConnect)
			    << "Bearer authentication rejected: unknown kid and authorization server unavailable";
			pendingToken.result.abort();
			pendingToken.callback(std::move(pendingToken.result));
		}
		mPendingTokens.clear();
	});
}

// KeyStore
BearerAuth::KeyStore::KeyStore(const shared_ptr<sofiasip::SuRoot>& root,
                               const Params& params,
                               const RefreshDelays& refresh,
                               function<void()>&& refreshCallback)
    : mKeyType{params.keyType}, mIssuer{params.issuer}, mHttpClient{root},
      mWellKnownRefreshTimer{root, refresh.wellKnownRefreshDelay}, mJWKSRefreshTimer{root, refresh.jwksRefreshDelay},
      mWellKnownRetryDelay{refresh.wellKnownRetryDelay}, mProcessPendingTokens{std::move(refreshCallback)} {
	switch (mKeyType) {
		case PubKeyType::file: {
			updateKeys({{kDefaultKid, {.key = params.key, .algo = kRS256}}});
			break;
		}
		case PubKeyType::wellKnown: {
			constexpr auto wellKnownPath = ".well-known/openid-configuration";
			auto issPath = mIssuer.str();
			if (issPath.back() != '/') issPath += "/";
			mWellKnownUrl = issPath + wellKnownPath;
			askForWellKnown();
			break;
		}
	}
}

void BearerAuth::KeyStore::askForWellKnown() {
	mHttpClient.requestGET(mWellKnownUrl, [this](string_view response) { onWellKnownResponse(response); });
}

void BearerAuth::KeyStore::onWellKnownResponse(string_view response) {
	auto quickRetry = [this] {
		checkKeysValidity();
		mWellKnownRefreshTimer.set([this] { askForWellKnown(); }, mWellKnownRetryDelay);
	};

	if (response.empty()) {
		LOGW_CTX(kOpenIDConnect) << "Failed to get the .well-known content from the authority server, retry in "
		                         << mWellKnownRetryDelay << " miliseconds";
		quickRetry();
		return;
	}

	LOGD_CTX(kOpenIDConnect) << "A .well-known response has been received from the authority server";
	mWellKnownRefreshTimer.set([this] { askForWellKnown(); });
	try {
		auto payload = JsonWrapper(nlohmann::json::parse(response));
		constexpr auto issuer = "issuer"sv;

		if (!payload.hasString(issuer)) {
			LOGW_CTX(kOpenIDConnect) << "Failed to find '" << issuer.data()
			                         << "' in .well-known authority server response";
		} else {
			try {
				auto iss = payload[issuer].get<string>();
				auto issUrl = HttpUrl(iss);
				if (!acceptIssuer(issUrl, mIssuer))
					LOGW_CTX(kOpenIDConnect)
					    << "Received an unexpected issuer '" << issUrl.str()
					    << "' from .well-known (expecting to be strictly equal to '" << mIssuer.str() << "')";
			} catch (const exception& e) {
				LOGW_CTX(kOpenIDConnect) << "Received an invalid issuer from .well-known: " << e.what();
			}
		}

		constexpr auto jwksUri = "jwks_uri"sv;
		if (!payload.hasString(jwksUri)) {
			LOGW_CTX(kOpenIDConnect) << "Failed to find " << jwksUri.data() << " in .well-known server response";
		}
		mKeyPath = payload[jwksUri].get<string>();
		askForJWKS();

	} catch (const exception& e) {
		LOGE_CTX(kOpenIDConnect) << "Unexpected error while parsing .well-known authority server response: "
		                         << e.what();
		quickRetry();
	}
}

void BearerAuth::KeyStore::askForJWKS() {
	// wait to receive the first wellknown response
	if (mKeyPath.empty()) return;

	// wait next response
	if (mKeyCacheUpdate == KeyCache::Pending) return;

	mHttpClient.requestGET(mKeyPath, [this](string_view response) { onJWKSResponse(response); });
	mKeyCacheUpdate = KeyCache::Pending;
}

void BearerAuth::KeyStore::onJWKSResponse(string_view response) {
	mJWKSRefreshTimer.set([this] { askForJWKS(); });

	try {
		if (response.empty()) {
			LOGW_CTX(kOpenIDConnect) << "Failed to get the JWKS content from the authority server";
			checkKeysValidity();
			// check if url has changed
			askForWellKnown();
			mKeyCacheUpdate = KeyCache::Required;
			return;
		}
		auto keys = parseJWKSResponse(response);
		updateKeys(keys);

	} catch (const exception& e) {
		LOGE_CTX(kOpenIDConnect) << "Unexpected error while parsing JWKS authority server response: " << e.what();
	}
}

void BearerAuth::KeyStore::updateKeys(const unordered_map<std::string, KeyInfo>& pubKeys) {
	mPubKeys = pubKeys;
	mKeyCacheUpdate = KeyCache::Done;
	mProcessPendingTokens();
}

void BearerAuth::KeyStore::checkKeysValidity() {
	for (auto pubKey = mPubKeys.begin(); pubKey != mPubKeys.end();) {
		if (isKeyValid(pubKey->second.notAfter)) {
			++pubKey;
			continue;
		}
		LOGI_CTX(kOpenIDConnect) << "Remove expired key with kid '" << pubKey->first << "'";
		pubKey = mPubKeys.erase(pubKey);
	}
}

BearerAuth::KeyInfo BearerAuth::KeyStore::getPubKey(const string& kid) const {
	const auto& keyId = mKeyType == PubKeyType::file ? kDefaultKid : kid;
	auto pubKey = mPubKeys.find(keyId);
	if (pubKey == mPubKeys.end()) return {};
	return pubKey->second;
}

} // namespace flexisip::bearer