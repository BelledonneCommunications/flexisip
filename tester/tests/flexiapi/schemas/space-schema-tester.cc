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

#include "flexiapi/schemas/space/space.hh"

#include <filesystem>
#include <fstream>
#include <functional>

#include "lib/nlohmann-json/json.hpp"

#include "flexiapi/schemas/space/bearer-json.hh"
#include "flexiapi/schemas/space/bearer.hh"
#include "flexiapi/schemas/space/space-json.hh"
#include "utils/test-patterns/test.hh"
#include "utils/test-suite.hh"
#include "utils/tmp-dir.hh"

using namespace std;
using namespace flexisip::flexiapi;
using namespace flexisip::bearer;
using namespace flexisip::tester;

namespace {

const auto kValidBearerConfig = nlohmann::json{
    {"realm", "realm"},
    {"audience", "audience"},
    {"sip_id_claim", "sip-id"},
    {"public_key_type", "file"},
    {"public_key_location", "/tmp/key"},
    {"authorization_server", "https://issuer.example/"},
};

const auto kValidSpaces = nlohmann::json::array({
    {
        {"name", "space-one"},
        {"domain", "example.com"},
        {"accounts", "accounts.json"},
    },
    {
        {"name", "space-two"},
        {"domain", "example.org"},
        {"oidc_authentication_configuration", kValidBearerConfig},
    },
});

void assertNoException(const function<void()>& test) {
	try {
		test();
	} catch (const exception&) {
		BC_FAIL("Unexpected exception");
	}
}

namespace space {

void validSchema() {
	assertNoException([] { verifySpacesSchemaIntegrity(kValidSpaces); });
}

void parsing() {
	{
		const auto space = kValidSpaces[0].get<Space>();

		BC_ASSERT_CPP_EQUAL(space.name, "space-one");
		BC_ASSERT_CPP_EQUAL(space.domain, "example.com");
		BC_ASSERT_CPP_EQUAL(space.accounts.value(), filesystem::path{"accounts.json"});
	}

	{
		const auto space = kValidSpaces[1].get<Space>();

		BC_ASSERT_CPP_EQUAL(space.name, "space-two");
		BC_ASSERT_CPP_EQUAL(space.domain, "example.org");
		BC_ASSERT_TRUE(space.oidc_authentication_configuration.has_value());
		BC_ASSERT_CPP_EQUAL(space.oidc_authentication_configuration->realm, "realm");
		BC_ASSERT_CPP_EQUAL(space.oidc_authentication_configuration->authorization_server.str(),
		                    "https://issuer.example/");
		BC_ASSERT_CPP_EQUAL(space.oidc_authentication_configuration->audience, "audience");
		BC_ASSERT_CPP_EQUAL(space.oidc_authentication_configuration->sip_id_claim, "sip-id");
		BC_ASSERT_CPP_EQUAL(space.oidc_authentication_configuration->public_key_type.value(), PubKeyType::file);
		BC_ASSERT_CPP_EQUAL(space.oidc_authentication_configuration->public_key_location.value(),
		                    filesystem::path{"/tmp/key"});
	}
}

void invalidRootType() {
	BC_ASSERT_THROWN(verifySpacesSchemaIntegrity(nlohmann::json::object()), nlohmann::json::type_error);
}

void invalidElementType() {
	BC_ASSERT_THROWN(verifySpacesSchemaIntegrity(nlohmann::json::array({"invalid"})), nlohmann::json::type_error);
}

void missingOrWrongTypeName() {
	BC_ASSERT_THROWN(verifySpacesSchemaIntegrity(nlohmann::json::array({{{"domain", "example.com"}}})),
	                 nlohmann::json::out_of_range);
	BC_ASSERT_THROWN(verifySpacesSchemaIntegrity(nlohmann::json::array({{{"name", 42}, {"domain", "example.com"}}})),
	                 nlohmann::json::type_error);
}

void missingOrWrongTypeDomain() {
	BC_ASSERT_THROWN(verifySpacesSchemaIntegrity(nlohmann::json::array({{{"name", "space"}}})),
	                 nlohmann::json::out_of_range);
	BC_ASSERT_THROWN(verifySpacesSchemaIntegrity(nlohmann::json::array({{{"name", "space"}, {"domain", 42}}})),
	                 nlohmann::json::type_error);
}

void duplicateDomain() {
	const auto config = nlohmann::json::array({
	    {{"name", "space-one"}, {"domain", "example.com"}},
	    {{"name", "space-two"}, {"domain", "example.com"}},
	});
	BC_ASSERT_THROWN(verifySpacesSchemaIntegrity(config), nlohmann::json::other_error);
}

void wrongTypeAccounts() {
	const auto config = nlohmann::json::array({{{"name", "space"}, {"domain", "example.com"}, {"accounts", 42}}});
	BC_ASSERT_THROWN(verifySpacesSchemaIntegrity(config), nlohmann::json::type_error);
}

void invalidNested() {
	const auto config = nlohmann::json::array({
	    {{"name", "space"}, {"domain", "example.com"}, {"oidc_authentication_configuration", nlohmann::json::object()}},
	});
	BC_ASSERT_THROWN(verifySpacesSchemaIntegrity(config), nlohmann::json::out_of_range);
}

} // namespace space

namespace bearer_config {
void validSchema() {
	assertNoException([] { verifyOidcAuthConfigSchemaIntegrity(kValidBearerConfig); });
}

void parsing() {
	const auto bearer = kValidBearerConfig.get<BearerConfig>();

	BC_ASSERT_CPP_EQUAL(bearer.realm, "realm");
	BC_ASSERT_CPP_EQUAL(bearer.authorization_server.str(), "https://issuer.example/");
	BC_ASSERT_CPP_EQUAL(bearer.audience, "audience");
	BC_ASSERT_CPP_EQUAL(bearer.sip_id_claim, "sip-id");
	BC_ASSERT_CPP_EQUAL(bearer.public_key_type.value(), PubKeyType::file);
	BC_ASSERT_CPP_EQUAL(bearer.public_key_location.value(), filesystem::path{"/tmp/key"});

	auto wellKnownBearerJson = kValidBearerConfig;
	wellKnownBearerJson["public_key_type"] = "well-known";
	wellKnownBearerJson["public_key_location"] = "";
	const auto wellKnownBearer = wellKnownBearerJson.get<BearerConfig>();

	BC_ASSERT_CPP_EQUAL(wellKnownBearer.realm, "realm");
	BC_ASSERT_CPP_EQUAL(wellKnownBearer.authorization_server.str(), "https://issuer.example/");
	BC_ASSERT_CPP_EQUAL(wellKnownBearer.audience, "audience");
	BC_ASSERT_CPP_EQUAL(wellKnownBearer.sip_id_claim, "sip-id");
	BC_ASSERT_CPP_EQUAL(wellKnownBearer.public_key_type.value(), PubKeyType::wellKnown);
	BC_ASSERT_CPP_EQUAL(wellKnownBearer.public_key_location.value(), filesystem::path{""});
}

void invalidRootType() {
	BC_ASSERT_THROWN(verifyOidcAuthConfigSchemaIntegrity(42), nlohmann::json::type_error);
}

void missingOrWrongTypeRequiredFields() {
	for (const auto& field : {"realm", "authorization_server", "audience", "sip_id_claim"}) {
		auto missing = kValidBearerConfig;
		missing.erase(field);
		BC_ASSERT_THROWN(missing.get<BearerConfig>(), nlohmann::json::out_of_range);

		auto wrongType = kValidBearerConfig;
		wrongType[field] = 42;
		BC_ASSERT_THROWN(wrongType.get<BearerConfig>(), nlohmann::json::type_error);
	}
}

void wrongTypeOptionalFields() {
	for (const auto& field : {"public_key_type", "public_key_location"}) {
		auto config = kValidBearerConfig;
		config[field] = 42;
		BC_ASSERT_THROWN(config.get<BearerConfig>(), nlohmann::json::type_error);
	}
}

} // namespace bearer_config

const TestSuite kSuite = {
    "FlexiapiSpaceSchema",
    {
        CLASSY_TEST(space::validSchema),
        CLASSY_TEST(space::parsing),
        CLASSY_TEST(space::invalidRootType),
        CLASSY_TEST(space::invalidElementType),
        CLASSY_TEST(space::missingOrWrongTypeName),
        CLASSY_TEST(space::missingOrWrongTypeDomain),
        CLASSY_TEST(space::duplicateDomain),
        CLASSY_TEST(space::wrongTypeAccounts),
        CLASSY_TEST(space::invalidNested),
        CLASSY_TEST(bearer_config::validSchema),
        CLASSY_TEST(bearer_config::parsing),
        CLASSY_TEST(bearer_config::invalidRootType),
        CLASSY_TEST(bearer_config::missingOrWrongTypeRequiredFields),
        CLASSY_TEST(bearer_config::wrongTypeOptionalFields),
    },
    SuiteDuration::Short,
};

} // namespace
