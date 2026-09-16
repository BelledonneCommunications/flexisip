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

#include "space-json.hh"

#include <string>

#include "lib/nlohmann-json/json.hpp"

#include "bearer-json.hh"

using namespace std;

namespace {
void ensureMandatoryStringPresence(const nlohmann::basic_json<>& jsonBody, const std::string& paramName) {
	if (!jsonBody.contains(paramName)) {
		throw nlohmann::json::out_of_range::create(403, "field '" + paramName + "' is missing", &jsonBody);
	}
	if (!jsonBody[paramName].is_string()) {
		throw nlohmann::json::type_error::create(302, "field '" + paramName + "' must be a string", &jsonBody);
	}
}
} // namespace

namespace flexisip::flexiapi {

void from_json(const nlohmann::json& nlohmann_json_j, Space& nlohmann_json_t) {
	verifySpaceSchemaIntegrity(nlohmann_json_j);
	Space nlohmann_json_default_obj{};
	NLOHMANN_JSON_FROM(name);
	NLOHMANN_JSON_FROM(domain);
	NLOHMANN_JSON_FROM_WITH_DEFAULT(host);
	NLOHMANN_JSON_FROM_WITH_DEFAULT(oidc_authentication_configuration);
	NLOHMANN_JSON_FROM_WITH_DEFAULT(accounts);
}

void verifySpacesSchemaIntegrity(const nlohmann::json& config) {
	if (!config.is_array()) {
		throw nlohmann::json::type_error::create(302, "type must be array", &config);
	}

	vector<string> domains{};
	for (const auto& space : config) {
		verifySpaceSchemaIntegrity(space);
		const string& domain = space["domain"];
		if (find(domains.begin(), domains.end(), domain) != domains.end()) {
			throw nlohmann::json::other_error::create(500, "duplicate field 'domain' found: " + domain, &space);
		} else {
			domains.push_back(domain);
		}
	}
}

void verifySpaceSchemaIntegrity(const nlohmann::json& space) {
	if (!space.is_object()) {
		throw nlohmann::json::type_error::create(302, "type must be object", &space);
	}

	ensureMandatoryStringPresence(space, "name");
	ensureMandatoryStringPresence(space, "domain");

	if (space.contains("host") && !space["host"].is_string()) {
		throw nlohmann::json::type_error::create(302, "field 'host' must be a string", &space);
	}

	if (space.contains("accounts") && !space["accounts"].is_string()) {
		throw nlohmann::json::type_error::create(302, "field 'accounts' must be a string", &space);
	}

	if (space.contains("oidc_authentication_configuration") &&
	    !space.at("oidc_authentication_configuration").is_null()) {
		verifyOidcAuthConfigSchemaIntegrity(space["oidc_authentication_configuration"]);
	}
}

} // namespace flexisip::flexiapi
