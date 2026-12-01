/*
    Flexisip, a flexible SIP proxy server with media capabilities.
    Copyright (C) 2010-2026 Belledonne Communications SARL, All rights reserved.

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

#include "spaces-store/spaces-store.hh"

#include <fstream>
#include <memory>

#include "lib/nlohmann-json/json.hpp"

#include "core-assert.hh"
#include "exceptions/bad-configuration.hh"
#include "flexiapi-builder.hh"
#include "flexiapi/config.hh"
#include "flexisip/configmanager.hh"
#include "http-mock/http-mock.hh"
#include "override-static.hh"
#include "sofia-sip/su_time.h"
#include "utils/string-utils.hh"
#include "utils/test-patterns/test.hh"
#include "utils/test-suite.hh"
#include "utils/tmp-dir.hh"

extern void (*_su_time)(su_time_t* tv);
extern su_time64_t (*_su_nanotime)(su_time64_t*);

using namespace std;
using namespace flexisip;
using namespace flexisip::flexiapi;
using namespace flexisip::tester;

namespace {

const vector<string> kTestDomains{"domain1.example.org", "domain2.example.org", "domain3.example.org"};

const auto makeAccountsData = [](const string& domain) {
	return nlohmann::json::array({{
	    {"type", "account"},
	    {"payload",
	     {
	         {"id", 0},
	         {"sip_uri", "sip:user@" + domain},
	         {
	             "call_forwardings",
	             nlohmann::json::array({
	                 {
	                     {"type", "always"},
	                     {"sip_uri", "sip:other-user@" + domain},
	                     {"forward_to", "sip_uri"},
	                     {"enabled", true},
	                 },
	             }),
	         },
	     }},
	}});
};

const auto makeSpace = [](const string& domain,
                          const std::optional<filesystem::path>& accountsFilePath = std::nullopt) {
	return nlohmann::json{
	    {"name", "space-" + domain},
	    {"domain", domain},
	    {"accounts", accountsFilePath.value_or("")},
	    {
	        "oidc_authentication_configuration",
	        {
	            {"realm", "realm-" + domain},
	            {"authorization_server", "https://issuer-" + domain},
	            {"audience", "audience-" + domain},
	            {"sip_id_claim", "sip-id"},
	        },
	    },
	};
};

namespace legacy {

void setSpacesDataConfiguration(const std::shared_ptr<ConfigManager>& cfg, const std::vector<std::string>& domains) {
	const auto authzCfg = cfg->getRoot()->getModuleSectionByRole("Authorization");
	authzCfg->get<ConfigBoolean>("enabled")->set("true");
	authzCfg->get<ConfigString>("auth-domains-mode")->set("static");
	authzCfg->get<ConfigStringList>("auth-domains")->set(string_utils::join(domains));
}

void testSpacesData(const SpacesStore& store, const vector<string>& expectedDomains) {
	for (const auto& domain : expectedDomains) {
		BC_ASSERT_TRUE(store.hasDomain(domain));
	}
}

/*
 * Test legacy configuration with only static (file) SpacesData.
 */
void spacesDataOnly() {
	const auto cfg = make_shared<ConfigManager>();
	setSpacesDataConfiguration(cfg, kTestDomains);

	const auto spacesStore = SpacesStore::make(make_shared<sofiasip::SuRoot>(), cfg, nullptr);
	BC_ASSERT_TRUE(spacesStore != nullptr);

	testSpacesData(*spacesStore, kTestDomains);
}

/**
 * Test that legacy configuration cannot be used together with new 'global::domains/domains-configuration' for
 * SpacesData.
 */
void spacesDataConfigConflict() {
	const auto cfg = make_shared<ConfigManager>();
	cfg->getRoot()
	    ->get<GenericStruct>("global::domains")
	    ->get<ConfigString>("domains-configuration")
	    ->set("/some/path");
	const auto authzCfg = cfg->getRoot()->getModuleSectionByRole("Authorization");
	authzCfg->get<ConfigBoolean>("enabled")->set("true");
	authzCfg->get<ConfigString>("auth-domains-mode")->set("static");

	BC_ASSERT_THROWN(SpacesStore::make(make_shared<sofiasip::SuRoot>(), cfg, nullptr), BadConfiguration);

	authzCfg->get<ConfigString>("auth-domains-mode")->set("flexiapi");

	BC_ASSERT_THROWN(SpacesStore::make(make_shared<sofiasip::SuRoot>(), cfg, nullptr), BadConfiguration);

	authzCfg->get<ConfigString>("auth-domains-mode")->set("legacy");
	authzCfg->get<ConfigStringList>("auth-domains")->set("example.org");

	BC_ASSERT_THROWN(SpacesStore::make(make_shared<sofiasip::SuRoot>(), cfg, nullptr), BadConfiguration);
}

} // namespace legacy

/**
 * Test successful creation of SpacesStore with valid 'global::domains/domains-configuration' file configuration.
 */
void createSpacesStoreWithFile() {
	const TmpDir dir("spaces-config");
	const auto domainsConfigFilePath = dir.path() / "spaces.json";

	vector<string> accountsPaths{};
	nlohmann::json domainsConfig = nlohmann::json::array();
	for (const auto& domain : kTestDomains) {
		const auto accountsDataFilePath = dir.path() / ("accounts-" + domain + ".json");
		accountsPaths.push_back(accountsDataFilePath);

		ofstream ofs(accountsDataFilePath);
		ofs << makeAccountsData(domain);

		domainsConfig.push_back(makeSpace(domain, accountsDataFilePath));
	}

	{
		ofstream ofs(domainsConfigFilePath);
		ofs << domainsConfig;
	}

	const auto cfg = make_shared<ConfigManager>();
	cfg->getRoot()
	    ->get<GenericStruct>("global::domains")
	    ->get<ConfigString>("domains-configuration")
	    ->set(domainsConfigFilePath.string());

	const auto spacesStore = SpacesStore::make(make_shared<sofiasip::SuRoot>(), cfg, nullptr);

	BC_ASSERT_TRUE(spacesStore != nullptr);

	for (const auto& domain : kTestDomains) {
		BC_ASSERT_TRUE(spacesStore->hasDomain(domain));
		BC_ASSERT_TRUE(spacesStore->getAccountsStore(domain).has_value());
	}
}

void createSpacesStoreInvalidJson() {
	const TmpDir dir("spaces-config");
	const auto domainsConfigFilePath = dir.path() / "spaces.json";

	{
		ofstream ofs(domainsConfigFilePath);
		ofs << "invalid json";
	}

	const auto cfg = make_shared<ConfigManager>();
	cfg->getRoot()
	    ->get<GenericStruct>("global::domains")
	    ->get<ConfigString>("domains-configuration")
	    ->set(domainsConfigFilePath.string());

	BC_ASSERT_THROWN(SpacesStore::make(make_shared<sofiasip::SuRoot>(), cfg, nullptr), BadConfiguration);
}

void createSpacesStoreInvalidJsonSchema() {
	const TmpDir dir("spaces-config");
	const auto domainsConfigFilePath = dir.path() / "spaces.json";

	{
		ofstream ofs(domainsConfigFilePath);
		ofs << nlohmann::json::array({{{"invalid", "schema"}}});
	}

	const auto cfg = make_shared<ConfigManager>();
	cfg->getRoot()
	    ->get<GenericStruct>("global::domains")
	    ->get<ConfigString>("domains-configuration")
	    ->set(domainsConfigFilePath.string());

	BC_ASSERT_THROWN(SpacesStore::make(make_shared<sofiasip::SuRoot>(), cfg, nullptr), BadConfiguration);
}

/**
 * Test successful creation of SpacesStore with valid 'global::domains/domains-configuration' flexiapi configuration.
 * Also check that the 'host' field of the spaces is used to reach the account-manager for sub-spaces.
 */
void createSpacesStoreWithFlexiapi() {
	// HTTP mocks creation
	constexpr auto subDomainApiPath = "/api/resolve/user@domain";
	std::string subDomainHost{"127.0.0.2"};
	std::string subDomain{"a.example.org"};

	nlohmann::json spaces = {
	    {
	        {"domain", "example.org"},
	        {"name", "example"},
	        {"host", "127.0.0.1"},
	    },
	    {
	        {"domain", subDomain},
	        {"name", "a"},
	        {"host", subDomainHost},
	    },
	};

	FlexiapiBuilder builder{};
	auto server = builder.setSpaces(spaces).build();
	const auto port = server->getFirstPort();

	auto subDomainServer = builder.setSpaces({}).addEndpoint(subDomainApiPath).build(subDomainHost, to_string(port));
	BC_HARD_ASSERT_CPP_EQUAL(subDomainServer->getFirstPort(), port);

	// SpacesStore creation
	const auto cfg = make_shared<ConfigManager>();
	cfg->getRoot()->get<GenericStruct>("global::domains")->get<ConfigString>("domains-configuration")->set("flexiapi");
	cfg->getRoot()
	    ->get<GenericStruct>("global::flexiapi")
	    ->get<ConfigString>("url")
	    ->set("https://127.0.0.1:" + to_string(port));
	cfg->getRoot()->get<GenericStruct>("global::flexiapi")->get<ConfigString>("api-key")->set("aRandomApiToken");

	auto sofiaRoot = make_shared<sofiasip::SuRoot>();
	auto http2Client = flexiapi::createClient(cfg, *sofiaRoot);
	const auto spacesStore = SpacesStore::make(sofiaRoot, cfg, http2Client);

	// Check initial request made by the SpacesStore to /api/spaces
	CoreAssert asserter{sofiaRoot};
	asserter
	    .iterateUpTo(
	        10, [&spacesStore, &subDomain] { return LOOP_ASSERTION(spacesStore->hasDomain(subDomain)); }, 200ms)
	    .hard_assert_passed();

	// Check that subdomains use their own FlexiAPI client
	auto flexiApiClient = spacesStore->getFlexiApiClient(subDomain).lock();
	BC_HARD_ASSERT_NOT_NULL(flexiApiClient);
	flexiApiClient->resolveByUri(
	    flexiapi::ApiFormattedUri(SipUri("sip:user@domain")),
	    [](const std::shared_ptr<HttpMessage>&, const std::shared_ptr<HttpResponse>&) {},
	    [](const std::shared_ptr<HttpMessage>&) {});

	asserter
	    .iterateUpTo(
	        10, [&subDomainServer] { return LOOP_ASSERTION(subDomainServer->getRequestReceivedCount() == 1); }, 200ms)
	    .assert_passed();
}

class SpacesObserverTester : public SpacesObserver {
public:
	vector<string> getNewDomains() const {
		return mNewDomains;
	}

	vector<string> getModifiedDomains() const {
		return mModifiedDomains;
	}
	vector<string> getRemovedDomains() const {
		return mRemovedDomains;
	}

	int getUpdateCount() const {
		return mUpdateCnt;
	}

	void onSpacesUpdated(const std::vector<std::string>& newDomains,
	                     const std::vector<std::string>& modifiedDomains,
	                     const std::vector<std::string>& removedDomains) noexcept override {
		++mUpdateCnt;

		mNewDomains = newDomains;
		ranges::sort(mNewDomains);
		mModifiedDomains = modifiedDomains;
		mRemovedDomains = removedDomains;
		ranges::sort(mRemovedDomains);
	}

private:
	int mUpdateCnt = 0;
	vector<string> mNewDomains{};
	vector<string> mModifiedDomains{};
	vector<string> mRemovedDomains{};
};

int offset = 0;

/**
 * Check the notification sent by the spacesStore when spaces are updated
 */
void spacesObserver() {
	// Override function to allow skipping time during the test
	StaticOverride<void (*)(su_time_t*)> overriddenSuTime{_su_time, [](su_time_t* tv) { tv->tv_sec += offset; }};
	StaticOverride<su_time64_t (*)(su_time64_t*)> overriddenNanoTime{
	    _su_nanotime, [](su_time64_t* t) { return *t = *t + uint64_t(offset) * 1000000000; }};

	// Http mock creation
	constexpr auto apiPath = "/api/spaces";

	http_mock::HttpMock server{apiPath};
	nlohmann::json spaces = {
	    {
	        {"domain", "willbedeleted.org"},
	        {"name", "willbedeleted"},
	    },
	    {
	        {"domain", "wontbemodified.org"},
	        {"name", "wontbemodified"},
	        {
	            "oidc_authentication_configuration",
	            {
	                {"realm", "somerealm"},
	                {"authorization_server", "https://auth.server.org"},
	                {"audience", "linphone"},
	                {"sip_id_claim", "impp"},
	            },
	        },
	    },
	    {
	        {"domain", "willbemodified.org"},
	        {"name", "willbemodified"},
	        {
	            "oidc_authentication_configuration",
	            {
	                {"realm", "somerealm"},
	                {"authorization_server", "https://auth.server.org"},
	                {"audience", "linphone"},
	                {"sip_id_claim", "impp"},
	            },
	        },
	    },
	};

	BC_HARD_ASSERT_TRUE(server.addResponseToGET(apiPath, spaces.dump()));
	const auto port = server.serveAsync();

	// SpacesStore creation
	const auto cfg = make_shared<ConfigManager>();
	cfg->getRoot()->get<GenericStruct>("global::domains")->get<ConfigString>("domains-configuration")->set("flexiapi");

	auto flexiapiSection = cfg->getRoot()->get<GenericStruct>("global::flexiapi");
	flexiapiSection->get<ConfigDuration<chrono::minutes>>("spaces-refresh-delay")->set("1min");
	flexiapiSection->get<ConfigString>("url")->set("https://127.0.0.1:" + to_string(port));
	flexiapiSection->get<ConfigString>("api-key")->set("my-api-key");

	auto sofiaRoot = make_shared<sofiasip::SuRoot>();
	auto http2Client = flexiapi::createClient(cfg, *sofiaRoot);
	const auto spacesStore = SpacesStore::make(sofiaRoot, cfg, http2Client);

	// Observer creation
	auto observer = make_shared<SpacesObserverTester>(SpacesObserverTester());
	spacesStore->addObserver(observer);

	// Check spaces at spacesStore creation
	CoreAssert asserter{sofiaRoot};
	auto expectedNewDomains = vector<string>{"willbedeleted.org", "willbemodified.org", "wontbemodified.org"};
	ranges::sort(expectedNewDomains);
	asserter
	    .iterateUpTo(
	        10,
	        [&observer, expectedNewDomains] {
		        FAIL_IF(observer->getUpdateCount() != 1);
		        FAIL_IF(observer->getNewDomains() != expectedNewDomains);
		        FAIL_IF(!observer->getModifiedDomains().empty());
		        FAIL_IF(!observer->getRemovedDomains().empty());
		        return ASSERTION_PASSED();
	        },
	        200ms)
	    .hard_assert_passed();

	// Update domains on the mock server
	spaces = {
	    {
	        {"domain", "newdomain.org"},
	        {"name", "newdomain"},
	    },
	    {
	        {"domain", "wontbemodified.org"},
	        {"name", "wontbemodified"},
	        {
	            "oidc_authentication_configuration",
	            {
	                {"realm", "somerealm"},
	                {"authorization_server", "https://auth.server.org"},
	                {"audience", "linphone"},
	                {"sip_id_claim", "impp"},
	            },
	        },
	    },
	    {
	        {"domain", "willbemodified.org"},
	        {"name", "willbemodified"},
	        {
	            "oidc_authentication_configuration",
	            {
	                {"realm", "anewrealm"},
	                {"authorization_server", "https://auth.server.org"},
	                {"audience", "linphone"},
	                {"sip_id_claim", "impp"},
	            },
	        },
	    },
	};
	BC_HARD_ASSERT_TRUE(server.addResponseToGET(apiPath, spaces.dump()));

	// Skip 61 seconds to have the FamDataManager asks for the spaces again
	offset = 61;

	// Check received spaces
	expectedNewDomains = vector<string>{"newdomain.org"};
	auto expectedModifiedDomains = vector<string>{"willbemodified.org"};
	auto expectedRemovedDomains = vector<string>{"willbedeleted.org"};
	asserter
	    .iterateUpTo(
	        10,
	        [&observer, &expectedNewDomains, &expectedModifiedDomains, &expectedRemovedDomains] {
		        FAIL_IF(observer->getUpdateCount() != 2);
		        FAIL_IF(observer->getNewDomains() != expectedNewDomains);
		        FAIL_IF(observer->getModifiedDomains() != expectedModifiedDomains);
		        FAIL_IF(observer->getRemovedDomains() != expectedRemovedDomains);
		        return ASSERTION_PASSED();
	        },
	        200ms)
	    .hard_assert_passed();
}

const TestSuite kSuite = {
    "SpacesStore",
    {
        CLASSY_TEST(legacy::spacesDataOnly),
        CLASSY_TEST(legacy::spacesDataConfigConflict),
        CLASSY_TEST(createSpacesStoreWithFile),
        CLASSY_TEST(createSpacesStoreInvalidJson),
        CLASSY_TEST(createSpacesStoreInvalidJsonSchema),
        CLASSY_TEST(createSpacesStoreWithFlexiapi),
        CLASSY_TEST(spacesObserver),
    },
    SuiteDuration::Short,
};
} // namespace
