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

#include <fstream>
#include <string>
#include <string_view>

#include "sofia-sip/su_time.h"

#include "lib/nlohmann-json/json.hpp"

#include <jwt/jwt.hpp>

#include "auth-utils.hh"
#include "rsa-keys.hh"
#include "sofia-wrapper/nta-agent.hh"
#include "utils/core-assert.hh"
#include "utils/http-mock/http1-mock.hh"
#include "utils/override-static.hh"
#include "utils/server/proxy-server.hh"
#include "utils/test-patterns/test.hh"
#include "utils/test-suite.hh"
#include "utils/tmp-dir.hh"

using namespace std;
using namespace std::string_literals;
using namespace sofiasip;
using namespace flexisip;
using namespace flexisip::tester;
using namespace flexisip::tester::authentication;

extern void (*_su_time)(su_time_t* tv);
extern su_time64_t (*_su_nanotime)(su_time64_t*);

namespace {
constexpr auto domainA = "a.example.org";
constexpr auto audienceA = "testDomainA";
const string userName = "alphonse";
const auto contact = userName + "@" + domainA;
const auto sipUri = "sip:"s + contact;
constexpr auto domainB = "b.example.org";
constexpr auto audienceB = "testDomainB";
constexpr auto domainC = "c.example.org";
constexpr auto audienceC = "testDomainC";
string clientB = "sip:TeddyBear"s + "@" + domainB;

struct SuiteScope {
	TmpDir dir;
	filesystem::path rsaPubKey;
};

auto sSuiteScope = std::optional<SuiteScope>();

string readParamValue(const msg_param_t* msgParams, const char* field) {
	auto fieldValue = msg_params_find(msgParams, field);
	string value(fieldValue ? fieldValue : "");
	if (value.find_first_of('"') != 0) return value;

	// quoted string
	unsigned int quoteSize = 2;
	if (value.size() < quoteSize) return string{};
	// remove quote
	return value.substr(1, value.size() - quoteSize);
}

string generateToken(string_view issuer, string_view sipUri, string_view kid, string_view aud) {
	jwt::jwt_object obj{jwt::params::algorithm("RS256"), jwt::params::secret(kRsaPrivKey)};
	obj.header().add_header("kid", kid);
	obj.add_claim("iss", issuer);
	obj.add_claim("sub", "testSubject");
	obj.add_claim("aud", aud);
	obj.add_claim("sip_identity", sipUri);
	obj.add_claim("iat", chrono::system_clock::now());
	obj.add_claim("exp", chrono::system_clock::now() + 60s);
	return obj.signature();
}

// Check that an authenticated request is rejected
void rejectUnauthReq() {
	Server proxy({
	    {"module::Registrar/reg-domains", "*"},
	    {"module::AuthOpenIDConnect/enabled", "true"},
	    {"module::AuthOpenIDConnect/authorization-server", "HtTPS://toto.example.org"},
	    {"module::AuthOpenIDConnect/realm", "example.org"},
	    {"module::AuthOpenIDConnect/audience", "test"},
	    {"module::AuthOpenIDConnect/sip-id-claim", "sip_identity"},
	    {"module::AuthOpenIDConnect/public-key-type", "file"},
	    {"module::AuthOpenIDConnect/public-key-location", sSuiteScope->rsaPubKey},
	    {"module::Authorization/enabled", "true"},
	    {"module::Authorization/auth-domains", domainA},
	});

	const auto& root = proxy.getRoot();
	proxy.start();
	NtaAgent UAClient(root, "sip:127.0.0.1:0");

	{
		// first REGISTER request is rejected, server reply with authentication parameters
		const auto request = registerRequest(sipUri, "1");
		const auto transaction = sendRequest(UAClient, root, request, proxy.getFirstPort());
		checkResponse(transaction, response_401_unauthorized);
	}
	{
		const auto clientA = "sip:myfriend@"s + domainA;
		// clang-format off
		string request(
		    "MESSAGE "s + clientA+ " SIP/2.0\r\n" +
			"Max-Forwards: 5\r\n"
			"To: <" + clientA + ">\r\n"
			"From: <" + sipUri + ">;tag=465687829\r\n"
			"Call-ID: 1053183492\r\n"
			"CSeq: 1 MESSAGE\r\n"
			"Contact: <" + sipUri + ";>;+sip.instance=fcm1Reg\r\n"
			"Content-Type: text/plain\r\n"
			"Ce message n'arrivera pas !\r\n");
		// clang-format on

		const auto transaction = sendRequest(UAClient, root, request, proxy.getFirstPort());
		checkResponse(transaction, response_407_proxy_auth_required);
	}
}

// Check that an authorization header that is not for the module doesn't cause an issue
void rejectDigestAuthReq() {
	const auto issuer = "https://example.org";
	const auto realm = "testRealm";

	Server proxy({
	    {"module::Registrar/reg-domains", "*"},
	    {"module::AuthOpenIDConnect/enabled", "true"},
	    {"module::AuthOpenIDConnect/authorization-server", issuer},
	    {"module::AuthOpenIDConnect/realm", realm},
	    {"module::AuthOpenIDConnect/audience", audienceA},
	    {"module::AuthOpenIDConnect/sip-id-claim", "sip_identity"},
	    {"module::AuthOpenIDConnect/public-key-type", "file"},
	    {"module::AuthOpenIDConnect/public-key-location", sSuiteScope->rsaPubKey},
	    {"module::Authorization/enabled", "true"},
	    {"module::Authorization/auth-domains", domainA},
	});

	const auto& root = proxy.getRoot();
	proxy.start();
	NtaAgent UAClient(root, "sip:127.0.0.1:0");

	// clang-format off
	string authorization(
		"Authorization: Digest username=\""s + userName + "\","
			" realm=\"" + realm + "\","
			" nonce=\"fake-nonce\","
			" uri="+ sipUri + ","
			" response=\"b3bbfb167db5b34da8285546af976a10\","
			" algorithm=MD5,"
			" opaque=\"fake-opaque\"\r\n");
	// clang-format on
	const auto request = registerRequest(sipUri, "1", authorization);
	const auto transaction = sendRequest(UAClient, root, request, proxy.getFirstPort());
	checkResponse(transaction, response_401_unauthorized);
}

/**
 * Check complete Bearer authentication process:
 * - the server replies with authentication parameters to an unauthenticated request
 * - the server accepts a valid token with the appropriate sip-identity
 */
void bearerAuth() {
	const auto issuer = "https://example.org";
	const auto realm = "testRealm";

	Server proxy({
	    {"module::Registrar/reg-domains", "*"},
	    {"module::AuthOpenIDConnect/enabled", "true"},
	    {"module::AuthOpenIDConnect/authorization-server", issuer},
	    {"module::AuthOpenIDConnect/realm", realm},
	    {"module::AuthOpenIDConnect/audience", audienceA},
	    {"module::AuthOpenIDConnect/sip-id-claim", "sip_identity"},
	    {"module::AuthOpenIDConnect/public-key-type", "file"},
	    {"module::AuthOpenIDConnect/public-key-location", sSuiteScope->rsaPubKey},
	    {"module::Authorization/enabled", "true"},
	    {"module::Authorization/auth-domains", domainA},
	});

	const auto& root = proxy.getRoot();
	proxy.start();
	NtaAgent UAClient(root, "sip:127.0.0.1:0");

	{
		// first REGISTER request is rejected, server reply with authentication parameters
		const auto request = registerRequest(sipUri, "1");
		const auto transaction = sendRequest(UAClient, root, request, proxy.getFirstPort());
		checkResponse(transaction, response_401_unauthorized);

		const auto* sipMsg = transaction->getResponse()->getSip();
		BC_HARD_ASSERT(sipMsg != nullptr);
		const auto* authMsg = sipMsg->sip_www_authenticate;
		BC_HARD_ASSERT(authMsg != nullptr);
		const auto* authParams = authMsg->au_params;
		BC_HARD_ASSERT(authParams != nullptr);
		BC_ASSERT_CPP_EQUAL(readParamValue(authParams, "authz_server"), issuer);
		BC_ASSERT_CPP_EQUAL(readParamValue(authParams, "realm"), realm);
	}

	// generate a valid authorization
	const auto token = generateToken(issuer, sipUri, "default", audienceA);
	const auto authorization = string("Authorization: Bearer "s + token + "\r\n");

	// REGISTER with a valid token but a different from sip uri
	{
		const auto anotherSipUri = "sip:another@"s + domainA;
		const auto request = registerRequest(anotherSipUri, "2", authorization);
		const auto transaction = sendRequest(UAClient, root, request, proxy.getFirstPort());
		checkResponse(transaction, response_401_unauthorized);
	}

	// REGISTER with a valid Authorization header
	{
		const auto request = registerRequest(sipUri, "2", authorization);
		const auto transaction = sendRequest(UAClient, root, request, proxy.getFirstPort());
		checkResponse(transaction, response_200_ok);
	}
}

// Send an authenticate message to a client of another proxy
// Expect success and that Proxy A removes its creadentials before forwarding message to B
void bearerMsgOfAToB() {
	constexpr auto issuerA = "https://a.example.org";
	constexpr auto issuerB = "https://b.example.org";
	constexpr auto realm = "testRealm";

	// add an entry module that check a proxy remove its credentials
	// the module registration is static, adding it to the 1st proxy will adding it to both
	auto expectedProxyAuth = 2;
	InjectedHooks hooks{
	    .onRequest =
	        [&expectedProxyAuth](std::unique_ptr<RequestSipEvent>&& requestEvent) {
		        auto numProxyAuth = 0;
		        const auto* sip = requestEvent->getSip();
		        auto* credentials = sip->sip_proxy_authorization;
		        while (credentials != nullptr) {
			        ++numProxyAuth;
			        credentials = credentials->au_next;
		        }
		        BC_ASSERT_CPP_EQUAL(numProxyAuth, expectedProxyAuth);
		        --expectedProxyAuth;
		        return std::move(requestEvent);
	        },
	};

	auto root = make_shared<sofiasip::SuRoot>();

	// register clientB contact address
	const auto& regFileB = sSuiteScope->dir.path() / "regFileB";
	ofstream(regFileB) << "<" << clientB << "> <sip:127.0.0.1:5460>";
	Server proxyB(
	    {
	        {"module::Registrar/reg-domains", domainB},
	        {"module::Registrar/static-records-file", regFileB},
	        {"module::AuthOpenIDConnect/enabled", "true"},
	        {"module::AuthOpenIDConnect/authorization-server", issuerB},
	        {"module::AuthOpenIDConnect/realm", realm},
	        {"module::AuthOpenIDConnect/audience", audienceB},
	        {"module::AuthOpenIDConnect/sip-id-claim", "sip_identity"},
	        {"module::AuthOpenIDConnect/public-key-type", "file"},
	        {"module::AuthOpenIDConnect/public-key-location", sSuiteScope->rsaPubKey},
	        {"module::Authorization/enabled", "true"},
	        {"module::Authorization/auth-domains", string(domainA) + " " + domainB},
	        // bypass forbidden inter domain request
	        {"module::Authorization/filter", "!from.uri.domain contains '"s + domainA + "'"},
	    },
	    root, &hooks);
	proxyB.start();
	SLOGD << "Start ProxyB with port: " << proxyB.getFirstPort();

	// register clientB contact address to proxyB
	const auto& regFileA = sSuiteScope->dir.path() / "regFileA";
	ofstream(regFileA) << "<" << clientB << "> <sip:127.0.0.1::" << proxyB.getFirstPort() << ">";

	Server proxyA(
	    {
	        {"module::Registrar/reg-domains", domainA},
	        {"module::Registrar/static-records-file", regFileA},
	        {"module::AuthOpenIDConnect/enabled", "true"},
	        {"module::AuthOpenIDConnect/authorization-server", issuerA},
	        {"module::AuthOpenIDConnect/realm", realm},
	        {"module::AuthOpenIDConnect/audience", audienceA},
	        {"module::AuthOpenIDConnect/sip-id-claim", "sip_identity"},
	        {"module::AuthOpenIDConnect/public-key-type", "file"},
	        {"module::AuthOpenIDConnect/public-key-location", sSuiteScope->rsaPubKey},
	        {"module::Authorization/enabled", "true"},
	        {"module::Authorization/auth-domains", domainA},
	        // bypass forbidden inter domain request
	        {"module::Authorization/filter", "!from.uri.domain contains '"s + domainA + "'"},
	    },
	    root);

	proxyA.start();
	SLOGD << "Start ProxyA with port: " << proxyA.getFirstPort();

	// add Route to bypass domain name resolution
	const auto routeDomainB = "Route: <sip:127.0.0.1:"s + proxyB.getFirstPort() + ";transport=tcp;lr>\r\n";
	const auto routeDomainA = "Route: <sip:127.0.0.1:"s + proxyA.getFirstPort() + ";transport=tcp;lr>\r\n";
	// generate a valid authorization for each Proxy
	const auto authorizationA =
	    "Proxy-Authorization: Bearer "s + generateToken(issuerA, sipUri, "default", audienceA) + "\r\n";
	const auto authorizationB =
	    "Proxy-Authorization: Bearer "s + generateToken(issuerB, sipUri, "default", audienceB) + "\r\n";

	// clang-format off
		string request(
		    "MESSAGE "s + clientB + " SIP/2.0\r\n" +
			"Max-Forwards: 5\r\n"
			"To: <" + clientB + ">\r\n"
			"From: <" + sipUri + ">;tag=465687829\r\n"
			"Call-ID: 1053183492\r\n"
			"CSeq: 1 MESSAGE\r\n"
			"Contact: <" + sipUri + ";>;+sip.instance=fcm1Reg\r\n"
			+ routeDomainA
			+ routeDomainB
			+ authorizationB
			+ authorizationA +
			"Content-Type: text/plain\r\n"
			"Ce message n'arrivera pas !\r\n");
	// clang-format on

	auto readMsgCounter = [](Server& proxy) {
		auto* global = proxy.getConfigManager()->getRoot()->get<GenericStruct>("global");
		return global->getStat("count-incoming-request-message")->read();
	};

	BC_ASSERT_CPP_EQUAL(readMsgCounter(proxyA), 0);
	BC_ASSERT_CPP_EQUAL(readMsgCounter(proxyB), 0);

	NtaAgent UAClient(root, "sip:127.0.0.1:0");
	const auto transaction = sendRequest(UAClient, root, request, proxyA.getFirstPort());
	// ensure each proxy received a message
	BC_ASSERT_CPP_EQUAL(readMsgCounter(proxyA), 1);
	BC_ASSERT_CPP_EQUAL(readMsgCounter(proxyB), 1);

	// expect success
	BC_ASSERT_CPP_EQUAL(transaction->getStatus(), 202);
	BC_ASSERT_CPP_EQUAL(expectedProxyAuth, 0);
}

// Simulate an unresponding authorization server and check that a request with an unknown kid is replied in 30s maximum.
void rejectRequestOnTimeout() {
	auto root = std::make_shared<sofiasip::SuRoot>();
	// mock an authorization server
	http_mock::Http1Srv httpSvr(root, http_mock::Protocol::Https);

	// Simulate an authorization server without providing a page for downloading certificates.
	const auto issuer = httpSvr.getUrl() + "/TEST";
	nlohmann::json wellknownBody = {{"issuer", issuer}, {"jwks_uri", issuer + "/jwks"}};
	httpSvr.addPage("/TEST/.well-known/openid-configuration", wellknownBody.dump());

	const auto realm = "testRealm";
	const auto domainsConfigPath = sSuiteScope->dir.path() / "domains-config.json";
	{
		nlohmann::json domainsConfig = nlohmann::json::array({{
		    {"name", "domain-a"},
		    {"domain", domainA},
		    {"realm",
		     {
		         {"realm", realm},
		         {
		             "bearer",
		             {
		                 {"authz_server", issuer},
		                 {"audience", audienceA},
		                 {"sip_id_claim", "sip_identity"},
		             },
		         },
		     }},
		}});
		ofstream(domainsConfigPath) << domainsConfig;
	}

	Server proxy(
	    {
	        {"global::domains/domains-configuration", domainsConfigPath.string()},
	        {"module::Registrar/reg-domains", "*"},
	        {"module::AuthOpenIDConnect/enabled", "true"},
	        {"module::Authorization/enabled", "true"},
	    },
	    root);

	proxy.start();
	NtaAgent UAClient(root, "sip:127.0.0.1:0");

	const auto token = generateToken(issuer, sipUri, "default", audienceA);
	const auto authorization = string("Authorization: Bearer "s + token + "\r\n");

	const auto request = registerRequest(sipUri, "2", authorization);
	const auto transaction =
	    UAClient.createOutgoingTransaction(request, std::string("sip:127.0.0.1:") + proxy.getFirstPort());

	CoreAssert asserter{root};
	// Wait for the request to be received.
	asserter
	    .iterateUpTo(
	        16, [&transaction] { return LOOP_ASSERTION(transaction->getStatus() == 100); }, 1s)
	    .assert_passed();

	// Fast-forward 30s.
	constexpr int offset = 30;
	StaticOverride<void (*)(su_time_t*)> overriddenSuTime{_su_time, [](su_time_t* tv) { tv->tv_sec += offset; }};
	StaticOverride<su_time64_t (*)(su_time64_t*)> overriddenNanoTime{
	    _su_nanotime, [](su_time64_t* t) { return *t = *t + uint64_t(offset) * 1e9; }};
	asserter
	    .iterateUpTo(
	        16,
	        [&transaction] {
		        FAIL_IF(!transaction->isCompleted());
		        FAIL_IF(transaction->getStatus() != 504);
		        return ASSERTION_PASSED();
	        },
	        1s)
	    .assert_passed();
}

namespace multidomain {

void bearerAuthWithDomainsConfiguration() {
	const auto issuerA = "https://issuer-a.example.org"s;
	const auto issuerB = "https://issuer-b.example.org"s;
	const auto issuerC = "https://issuer-c.example.org"s;
	const auto realmA = "realm-a"s;
	const auto realmB = "realm-b"s;
	const auto realmC = "realm-c"s;
	const auto clientA = "sip:alphonse@"s + domainA;
	const auto clientB = "sip:teddy@"s + domainB;
	const auto clientC = "sip:charlie@"s + domainC;

	const auto domainsConfigPath = sSuiteScope->dir.path() / "domains-config.json";
	{
		nlohmann::json domainsConfig = nlohmann::json::array({
		    {
		        {"name", "domain-a"},
		        {"domain", domainA},
		        {"realm",
		         {
		             {"realm", realmA},
		             {
		                 "bearer",
		                 {
		                     {"authz_server", issuerA},
		                     {"audience", audienceA},
		                     {"sip_id_claim", "sip_identity"},
		                     {"public_key_type", "file"},
		                     {"public_key_location", sSuiteScope->rsaPubKey.string()},
		                 },
		             },
		         }},
		    },
		    {
		        {"name", "domain-b"},
		        {"domain", domainB},
		        {"realm",
		         {
		             {"realm", realmB},
		             {
		                 "bearer",
		                 {
		                     {"authz_server", issuerB},
		                     {"audience", audienceB},
		                     {"sip_id_claim", "sip_identity"},
		                     {"public_key_type", "file"},
		                     {"public_key_location", sSuiteScope->rsaPubKey.string()},
		                 },
		             },
		         }},
		    },
		    {
		        {"name", "domain-c"},
		        {"domain", domainC},
		        {"realm",
		         {
		             {"realm", realmC},
		             {
		                 "bearer",
		                 {
		                     {"authz_server", issuerC},
		                     {"audience", audienceC},
		                     {"sip_id_claim", "sip_identity"},
		                     {"public_key_type", "file"},
		                     {"public_key_location", sSuiteScope->rsaPubKey.string()},
		                 },
		             },
		         }},
		    },
		});
		ofstream(domainsConfigPath) << domainsConfig;
	}

	Server proxy({
	    {"global::domains/domains-configuration", domainsConfigPath.string()},
	    {"module::Registrar/reg-domains", "*"},
	    {"module::AuthOpenIDConnect/enabled", "true"},
	    {"module::Authorization/enabled", "true"},
	});

	const auto& root = proxy.getRoot();
	proxy.start();
	NtaAgent UAClient(root, "sip:127.0.0.1:0");

	// Matching issuer, client and audience for domainA: should be accepted.
	{
		const auto authorization =
		    "Authorization: Bearer "s + generateToken(issuerA, clientA, "default", audienceA) + "\r\n";
		const auto request = registerRequest(clientA, "1", authorization);
		const auto transaction = sendRequest(UAClient, root, request, proxy.getFirstPort());
		checkResponse(transaction, response_200_ok);
	}

	// Matching issuer, client and audience for domainB: should be accepted.
	{
		const auto authorization =
		    "Authorization: Bearer "s + generateToken(issuerB, clientB, "default", audienceB) + "\r\n";
		const auto request = registerRequest(clientB, "2", authorization);
		const auto transaction = sendRequest(UAClient, root, request, proxy.getFirstPort());
		checkResponse(transaction, response_200_ok);
	}

	// Client from domain A tries to authenticate with domain B's issuer and audience: should be rejected.
	{
		const auto authorization =
		    "Authorization: Bearer "s + generateToken(issuerB, clientA, "default", audienceB) + "\r\n";
		const auto request = registerRequest(clientA, "3", authorization);
		const auto transaction = sendRequest(UAClient, root, request, proxy.getFirstPort());
		checkResponse(transaction, response_401_unauthorized);
	}

	// Client from domain C tries to authenticate with domain A's issuer and audience: should be rejected.
	{
		const auto authorization =
		    "Authorization: Bearer "s + generateToken(issuerA, clientC, "default", audienceA) + "\r\n";
		const auto request = registerRequest(clientC, "4", authorization);
		const auto transaction = sendRequest(UAClient, root, request, proxy.getFirstPort());
		checkResponse(transaction, response_401_unauthorized);
	}
}

} // namespace multidomain

/**
 * SIP RFC: https://datatracker.ietf.org/doc/html/rfc3261#section-22
 * HTTP RFC: https://datatracker.ietf.org/doc/html/rfc2617
 */
const TestSuite kSuite{
    "AuthOpenIDConnect",
    {
        CLASSY_TEST(rejectUnauthReq),
        CLASSY_TEST(rejectDigestAuthReq),
        CLASSY_TEST(bearerAuth),
        CLASSY_TEST(bearerMsgOfAToB),
        CLASSY_TEST(rejectRequestOnTimeout),
        CLASSY_TEST(multidomain::bearerAuthWithDomainsConfiguration),
    },
    Hooks()
        .beforeSuite([]() {
	        auto dir = TmpDir(kSuite.getName());
	        auto rsaPubKeyPath = dir.path() / "keyFile";
	        ofstream(rsaPubKeyPath) << kRsaPubKey;
	        sSuiteScope.emplace(SuiteScope{
	            .dir = std::move(dir),
	            .rsaPubKey = std::move(rsaPubKeyPath),
	        });
	        return 0;
        })
        .afterSuite([]() {
	        sSuiteScope.reset();
	        return 0;
        }),
};
} // namespace