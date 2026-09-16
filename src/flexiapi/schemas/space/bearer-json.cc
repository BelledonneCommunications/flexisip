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

#include "bearer-json.hh"

#include "lib/nlohmann-json/json.hpp"

#include "flexiapi/schemas/schemas-json.hh"

using namespace std;

namespace flexisip::flexiapi {

void from_json(const nlohmann ::json& nlohmann_json_j, BearerConfig& nlohmann_json_t) {
	verifyOidcAuthConfigSchemaIntegrity(nlohmann_json_j);
	BearerConfig nlohmann_json_default_obj{};
	NLOHMANN_JSON_FROM(realm);
	NLOHMANN_JSON_FROM(authorization_server);
	if (nlohmann_json_t.authorization_server.getSchemeType() != HttpUrl::Scheme::https) {
		throw std::runtime_error("Invalid URL: " + nlohmann_json_t.authorization_server.str() +
		                         ", 'authorization_server' URL must be HTTPS");
	}
	NLOHMANN_JSON_FROM(audience);
	NLOHMANN_JSON_FROM(sip_id_claim);
	NLOHMANN_JSON_FROM_WITH_DEFAULT(public_key_type);
	NLOHMANN_JSON_FROM_WITH_DEFAULT(public_key_location);
}

void verifyOidcAuthConfigSchemaIntegrity(const nlohmann::json& config) {
	if (!config.is_object()) {
		throw nlohmann::json::type_error::create(302, "type must be object", &config);
	}

	// Required fields.
	for (const auto& fieldName : {"realm", "authorization_server", "audience", "sip_id_claim"}) {
		if (!config.contains(fieldName)) {
			throw nlohmann::json::out_of_range::create(403, "field '"s + fieldName + "' is missing", &config);
		}
		const auto& field = config[fieldName];
		if (!field.is_string()) {
			throw nlohmann::json::type_error::create(302, "field '"s + fieldName + "' should be a string", &config);
		}
	}

	// Optional fields.
	for (const auto& fieldName : {"public_key_type", "public_key_location"}) {
		if (config.contains(fieldName) && !config[fieldName].is_string()) {
			throw nlohmann::json::type_error::create(302, "field '"s + fieldName + "' should be a string", &config);
		}
	}
}

} // namespace flexisip::flexiapi